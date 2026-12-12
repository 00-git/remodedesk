//! D3D11 硬件解码（#6）：Media Foundation 的 H.264 解码 MFT + D3D11 纹理输出。
//!
//! 目标是**零拷贝**：解码出来的 NV12 就是 D3D11 纹理，直接交给 GPU 呈现，
//! 不经过 CPU 上传。做法是标准 D3D11VA 路线：
//!
//! 1. 建带 `VIDEO_SUPPORT` 的 D3D11 设备，配一个 `IMFDXGIDeviceManager`
//! 2. 用 `CLSID_CMSH264DecoderMFT`，解锁异步，`SET_D3D_MANAGER` 之后输出 NV12 纹理
//! 3. 事件驱动 `METransformHaveOutput`，每次等待都有超时（mfenc 就卡在盲等上）
//!
//! 任何一步失败都返回 Err，调用方回退 openh264 软解。

use windows::core::{Interface, GUID};
use windows::Win32::Foundation::TRUE;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_DEFAULT,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_NV12, DXGI_SAMPLE_DESC};
use windows::Win32::Media::MediaFoundation::{
    IMFDXGIBuffer, IMFDXGIDeviceManager, IMFMediaEventGenerator, IMFMediaType, IMFMediaBuffer,
    IMFSample, IMFTransform, MFCreateDXGIDeviceManager, MFCreateMediaType, MFCreateMemoryBuffer,
    MFCreateSample, MFStartup, MFVideoFormat_H264, MFVideoFormat_NV12, MF_EVENT_FLAG_NO_WAIT,
    MF_MT_FRAME_SIZE, MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE, MF_TRANSFORM_ASYNC_UNLOCK, MFMediaType_Video,
    MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_END_OF_STREAM, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
    MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_STREAM_INFO, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MF_VERSION, MFSTARTUP_NOSOCKET, METransformHaveOutput, METransformNeedInput,
};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};

/// CMSH264DecoderMFT 的 CLSID（windows crate 没导出这个常量）
const CLSID_CMSH264DECODERMFT: GUID = GUID::from_u128(0x62ce7e72_4c71_4d20_b15d_452831a87d9d);

fn hr_err(step: &str, e: windows::core::Error) -> String {
    format!("{step}: {e}")
}

/// 解码器需要的 D3D11 世界：设备 + 上下文 + 设备管理器
pub struct VideoDevice {
    pub device: ID3D11Device,
    pub context: ID3D11DeviceContext,
    pub manager: IMFDXGIDeviceManager,
    pub token: u32,
}

impl VideoDevice {
    pub fn new() -> Result<Self, String> {
        unsafe {
            let co = CoInitializeEx(None, COINIT_MULTITHREADED);
            let mf = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            let flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                Default::default(),
                flags,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| hr_err("创建 D3D11 设备失败", e))?;
            let device = device.ok_or("D3D11 设备为空")?;
            let context = context.ok_or("D3D11 上下文为空")?;

            // MF 文档要求：把设备交给设备管理器前，先把多线程保护打开，否则解码器会崩
            if let Ok(mt) = device.cast::<windows::Win32::Graphics::Direct3D11::ID3D11Multithread>() {
                let _ = mt.SetMultithreadProtected(true);
            }

            let mut token = 0u32;
            let mut manager: Option<IMFDXGIDeviceManager> = None;
            MFCreateDXGIDeviceManager(&mut token, &mut manager)
                .map_err(|e| hr_err("创建 DXGI 设备管理器失败", e))?;
            let manager = manager.ok_or("DXGI 设备管理器为空")?;
            manager
                .ResetDevice(&device, token)
                .map_err(|e| hr_err("把 D3D11 设备交给设备管理器失败", e))?;

            Ok(Self {
                device,
                context,
                manager,
                token,
            })
        }
    }

    /// 建一张 NV12 纹理（解码器的渲染目标）
    pub fn nv12_texture(&self, w: u32, h: u32) -> Result<ID3D11Texture2D, String> {
        let desc = D3D11_TEXTURE2D_DESC {
            Width: w,
            Height: h,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_NV12,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex: Option<ID3D11Texture2D> = None;
        unsafe {
            self.device
                .CreateTexture2D(&desc, None, Some(&mut tex))
                .map_err(|e| hr_err("创建 NV12 纹理失败", e))?;
        }
        tex.ok_or_else(|| "NV12 纹理为空".to_string())
    }
}

/// 硬解器：喂 Annex-B 的 H.264，拿到 NV12 纹理
pub struct HwDecoder {
    pub video: VideoDevice,
    mft: IMFTransform,
    events: IMFMediaEventGenerator,
    width: u32,
    height: u32,
    provides_samples: bool,
}

impl HwDecoder {
    pub fn new(width: u32, height: u32) -> Result<Self, String> {
        let video = VideoDevice::new()?;
        unsafe {
            let mft: IMFTransform = windows::Win32::System::Com::CoCreateInstance(
                &CLSID_CMSH264DECODERMFT,
                None,
                windows::Win32::System::Com::CLSCTX_INPROC_SERVER,
            )
            .map_err(|e| hr_err("创建 H.264 硬解 MFT 失败", e))?;

            // 解锁异步：不解锁的话后面 ProcessOutput 会一直返回需要更多输入
            let attrs = mft
                .GetAttributes()
                .map_err(|e| hr_err("取 MFT 属性失败", e))?;
            attrs
                .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                .map_err(|e| hr_err("解锁异步 MFT 失败", e))?;

            // 只有异步 MFT 才能接管 D3D11 设备管理器；同步 MFT 上发这条消息会直接在
            // 解码器内部崩掉（实测 access violation），所以先判断再决定。
            let is_async = attrs
                .GetUINT32(&windows::Win32::Media::MediaFoundation::MF_TRANSFORM_ASYNC)
                .unwrap_or(0);
            if is_async == 0 {
                return Err(
                    "系统的 H.264 解码 MFT 不是异步的（async=0），无法接管 D3D11 管理器，\
                     零拷贝硬解不可用"
                        .into(),
                );
            }
            mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, video.token as usize)
                .map_err(|e| hr_err("把 D3D 管理器交给解码器失败", e))?;
            let in_type = media_type(MFMediaType_Video, MFVideoFormat_H264, width, height)?;
            mft.SetInputType(0, &in_type, 0)
                .map_err(|e| hr_err("设置输入类型失败", e))?;
            let out_type = media_type(MFMediaType_Video, MFVideoFormat_NV12, width, height)?;
            mft.SetOutputType(0, &out_type, 0)
                .map_err(|e| hr_err("设置输出类型（NV12）失败", e))?;
            mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)
                .map_err(|e| hr_err("开始流失败", e))?;
            mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0).ok();
            let info: MFT_OUTPUT_STREAM_INFO = mft
                .GetOutputStreamInfo(0)
                .map_err(|e| hr_err("取输出流信息失败", e))?;
            let provides_samples = (info.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32) != 0;

            let events: IMFMediaEventGenerator = mft
                .cast()
                .map_err(|e| hr_err("取事件发生器失败", e))?;

            Ok(Self {
                video,
                mft,
                events,
                width,
                height,
                provides_samples,
            })
        }
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// 喂一帧 Annex-B 数据，返回解出来的 NV12 纹理（可能为空：B 帧/首帧延迟）
    pub fn decode(&mut self, annexb: &[u8]) -> Result<Vec<ID3D11Texture2D>, String> {
        unsafe {
            let sample = make_sample(annexb)?;
            // 需要输入时才能 ProcessInput，否则返回错
            self.mft
                .ProcessInput(0, &sample, 0)
                .map_err(|e| hr_err("送输入失败", e))?;
            self.drain()
        }
    }

    /// 不上新输入，只把解码器里排队的输出取出来
    pub fn drain(&mut self) -> Result<Vec<ID3D11Texture2D>, String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
        let mut frames = Vec::new();
        loop {
            if std::time::Instant::now() > deadline {
                break;
            }
            let mut pending = false;
            unsafe {
                // 不阻塞地看有没有事件，避免 mfenc 那种死等
                match self.events.GetEvent(MF_EVENT_FLAG_NO_WAIT) {
                    Ok(event) => {
                        let status = event.GetStatus().map_err(|e| hr_err("取事件状态失败", e))?;
                        if status == windows::core::HRESULT(METransformNeedInput.0 as i32) {
                            break; // 等下一次输入
                        }
                        if status == windows::core::HRESULT(METransformHaveOutput.0 as i32) {
                            pending = true;
                        }
                    }
                    Err(_) => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                        continue;
                    }
                }
            }
            if !pending {
                continue;
            }
            match self.pull_outputs() {
                Ok(mut f) => {
                    if f.is_empty() {
                        break;
                    }
                    frames.append(&mut f);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(frames)
    }

    fn pull_outputs(&mut self) -> Result<Vec<ID3D11Texture2D>, String> {
        use windows::Win32::Media::MediaFoundation::MFT_OUTPUT_DATA_BUFFER;
        let mut frames = Vec::new();
        loop {
            let mut out = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: std::mem::ManuallyDrop::new(None),
                dwStatus: 0,
                pEvents: std::mem::ManuallyDrop::new(None),
            };
            let mut status = 0u32;
            let hr = unsafe { self.mft.ProcessOutput(0, std::slice::from_mut(&mut out), &mut status) };
            match hr {
                Ok(()) => {
                    if let Some(sample) = out.pSample.take() {
                        if let Some(tex) = sample_texture(&sample, &self.video) {
                            frames.push(tex);
                        }
                    }
                    if out.pEvents.is_some() {
                        // 视频解码没有要处理的 stream change，忽略
                    }
                }
                Err(_) => break,
            }
        }
        let _ = self.provides_samples;
        Ok(frames)
    }

    /// 结束流（换分辨率或退出时用）
    pub fn flush(&mut self) {
        unsafe {
            self.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0)
                .ok();
        }
    }
}

fn media_type(
    major: GUID,
    subtype: GUID,
    w: u32,
    h: u32,
) -> Result<IMFMediaType, String> {
    unsafe {
        let t = MFCreateMediaType().map_err(|e| hr_err("创建媒体类型失败", e))?;
        t.SetGUID(&MF_MT_MAJOR_TYPE, &major)
            .map_err(|e| hr_err("设置主类型失败", e))?;
        t.SetGUID(&MF_MT_SUBTYPE, &subtype)
            .map_err(|e| hr_err("设置子类型失败", e))?;
        let _ = t.SetUINT64(&MF_MT_FRAME_SIZE, ((w as u64) << 32) | h as u64);
        Ok(t)
    }
}

fn make_sample(annexb: &[u8]) -> Result<IMFSample, String> {
    unsafe {
        let buffer: IMFMediaBuffer = MFCreateMemoryBuffer(annexb.len() as u32)
            .map_err(|e| hr_err("创建输入缓冲失败", e))?;
        let mut ptr = std::ptr::null_mut();
        buffer
            .Lock(&mut ptr, None, None)
            .map_err(|e| hr_err("锁定输入缓冲失败", e))?;
        std::ptr::copy_nonoverlapping(annexb.as_ptr(), ptr, annexb.len());
        buffer.Unlock().ok();
        buffer
            .SetCurrentLength(annexb.len() as u32)
            .map_err(|e| hr_err("设置缓冲长度失败", e))?;
        let sample = MFCreateSample().map_err(|e| hr_err("创建样本失败", e))?;
        sample
            .AddBuffer(&buffer)
            .map_err(|e| hr_err("样本挂缓冲失败", e))?;
        Ok(sample)
    }
}

/// 从输出样本里取出它包着的 D3D11 纹理（零拷贝的关键一步）
fn sample_texture(sample: &IMFSample, _video: &VideoDevice) -> Option<ID3D11Texture2D> {
    unsafe {
        let buffer: IMFMediaBuffer = sample.GetBufferByIndex(0).ok()?;
        let dxgi: IMFDXGIBuffer = buffer.cast().ok()?;
        let mut res: *mut std::ffi::c_void = std::ptr::null_mut();
        let iid = ID3D11Texture2D::IID;
        dxgi.GetResource(
            &iid,
            &mut res as *mut _ as *mut *mut std::ffi::c_void,
        )
        .ok()?;
        if res.is_null() {
            return None;
        }
        Some(ID3D11Texture2D::from_raw(res))
    }
}

/// 自检：能不能建起设备与解码器（`rd hwdec-check` 用）
/// 探测：枚举所有 H.264 解码器 MFT，报告是否 async / D3D11 aware
pub fn probe_decoders() -> Vec<String> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let _ = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
        let mut out = Vec::new();
        let out_type = windows::Win32::Media::MediaFoundation::MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_H264,
        };
        let mut activates: *mut Option<windows::Win32::Media::MediaFoundation::IMFActivate> =
            std::ptr::null_mut();
        let mut count = 0u32;
        let rc = windows::Win32::Media::MediaFoundation::MFTEnumEx(
            windows::Win32::Media::MediaFoundation::MFT_CATEGORY_VIDEO_DECODER,
            windows::Win32::Media::MediaFoundation::MFT_ENUM_FLAG_ALL,
            Some(&out_type),
            None,
            &mut activates,
            &mut count,
        );
        if rc.is_err() || activates.is_null() {
            return vec![format!("MFTEnumEx 失败: {rc:?}")];
        }
        let list = std::slice::from_raw_parts(activates, count as usize);
        for a in list.iter().flatten() {
            if let Ok(mft) = a.ActivateObject::<IMFTransform>() {
                if let Ok(attrs) = mft.GetAttributes() {
                    use windows::Win32::Media::MediaFoundation::*;
                    let async_flag = attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0);
                    let d3d11 = attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0);
                    let dxva = attrs.GetUINT32(&MF_SA_D3D_AWARE).unwrap_or(0);
                    out.push(format!(
                        "async={async_flag} d3d11_aware={d3d11} dxva={dxva}"
                    ));
                }
            }
        }
        out
    }
}

pub fn self_check() -> Result<String, String> {
    let video = VideoDevice::new()?;
    let dec = HwDecoder::new(1920, 1080)?;
    let _ = &video;
    let (w, h) = dec.size();
    let tex = dec.video.nv12_texture(w, h)?;
    let desc = unsafe {
        let mut d = D3D11_TEXTURE2D_DESC::default();
        tex.GetDesc(&mut d);
        d
    };
    let _ = TRUE;
    Ok(format!(
        "D3D11 硬解可用：{}x{}，NV12 纹理格式 {}",
        w, h, desc.Format.0
    ))
}
