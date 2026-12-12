//! L1 + L2：D3D11 设备、适配器/输出枚举、DXGI Desktop Duplication 采集。
//!
//! 选适配器铁律：**按"输出挂在哪块卡上"选**，不能取枚举到的第一个
//! （混合显卡机器上，同一块卡会出现多个适配器，其中有的没有输出）。

use std::time::Instant;

use windows::core::{Interface, Result};
use windows::Win32::Foundation::{HMODULE, RECT};
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL_11_0,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
    D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC,
    D3D11_USAGE_STAGING,
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Resource, ID3D11Texture2D,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_MODE_DESC};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_DESC1, DXGI_ENUM_MODES, DXGI_ERROR_ACCESS_LOST,
    DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, IDXGIAdapter, IDXGIAdapter1, IDXGIFactory1,
    IDXGIOutput, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
};

#[derive(Debug, Clone)]
pub struct OutputInfo {
    pub device_name: String,
    pub width: i32,
    pub height: i32,
    pub attached: bool,
    pub max_refresh_hz: u32,
}

#[derive(Debug, Clone)]
pub struct AdapterInfo {
    pub name: String,
    pub vendor_id: u32,
    pub device_id: u32,
    pub vram_mb: u64,
    pub d3d11_ok: bool,
    pub outputs: Vec<OutputInfo>,
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn adapter_desc(adapter: &IDXGIAdapter1) -> Result<DXGI_ADAPTER_DESC1> {
    unsafe { adapter.GetDesc1() }
}

fn output_info(output: &IDXGIOutput) -> Result<OutputInfo> {
    let desc = unsafe { output.GetDesc() }?;
    let rect = desc.DesktopCoordinates;
    let width = rect.right - rect.left;
    let height = rect.bottom - rect.top;

    let mut max_refresh_hz = 0u32;
    let mut count = 0u32;
    let enum_ok = unsafe {
        output.GetDisplayModeList(DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ENUM_MODES(0), &mut count, None)
    };
    if enum_ok.is_ok() && count > 0 {
        let mut modes: Vec<DXGI_MODE_DESC> = vec![unsafe { std::mem::zeroed() }; count as usize];
        let mut got = count;
        let list_ok = unsafe {
            output.GetDisplayModeList(
                DXGI_FORMAT_B8G8R8A8_UNORM,
                DXGI_ENUM_MODES(0),
                &mut got,
                Some(modes.as_mut_ptr()),
            )
        };
        if list_ok.is_ok() {
            for m in modes.iter().take(got as usize) {
                let den = m.RefreshRate.Denominator.max(1);
                let hz = m.RefreshRate.Numerator / den;
                if hz > max_refresh_hz {
                    max_refresh_hz = hz;
                }
            }
        }
    }

    Ok(OutputInfo {
        device_name: wide_to_string(&desc.DeviceName),
        width,
        height,
        attached: desc.AttachedToDesktop.as_bool(),
        max_refresh_hz,
    })
}

fn create_device(adapter: Option<&IDXGIAdapter>) -> Result<(ID3D11Device, ID3D11DeviceContext)> {
    let mut device: Option<ID3D11Device> = None;
    let mut context: Option<ID3D11DeviceContext> = None;
    let mut level = D3D_FEATURE_LEVEL_11_0;
    let flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
    let driver = if adapter.is_some() {
        D3D_DRIVER_TYPE_UNKNOWN
    } else {
        D3D_DRIVER_TYPE_HARDWARE
    };
    unsafe {
        D3D11CreateDevice(
            adapter,
            driver,
            HMODULE::default(),
            flags,
            Some(&[D3D_FEATURE_LEVEL_11_0]),
            D3D11_SDK_VERSION,
            Some(&mut device),
            Some(&mut level),
            Some(&mut context),
        )?;
    }
    Ok((device.unwrap(), context.unwrap()))
}

fn try_create_device(adapter: Option<&IDXGIAdapter>) -> bool {
    create_device(adapter).is_ok()
}

/// 枚举所有适配器与输出，并逐个验证能否创建 D3D11 设备。
pub fn adapter_list() -> Result<Vec<AdapterInfo>> {
    let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1()? };
    let mut out = Vec::new();

    let mut index = 0u32;
    loop {
        let adapter = match unsafe { factory.EnumAdapters1(index) } {
            Ok(a) => a,
            Err(_) => break,
        };
        let desc = adapter_desc(&adapter)?;

        let mut outputs = Vec::new();
        let mut oi = 0u32;
        loop {
            match unsafe { adapter.EnumOutputs(oi) } {
                Ok(o) => {
                    outputs.push(output_info(&o)?);
                    oi += 1;
                }
                Err(_) => break,
            }
        }

        let d3d11_ok = match adapter.cast::<IDXGIAdapter>() {
            Ok(a) => try_create_device(Some(&a)),
            Err(_) => false,
        };

        out.push(AdapterInfo {
            name: wide_to_string(&desc.Description),
            vendor_id: desc.VendorId,
            device_id: desc.DeviceId,
            vram_mb: (desc.DedicatedVideoMemory / (1024 * 1024)) as u64,
            d3d11_ok,
            outputs,
        });
        index += 1;
    }

    Ok(out)
}

#[derive(Debug, Clone, Copy)]
pub struct FrameMeta {
    /// 距上一帧期间被合并掉的帧数（0 = 没有合并）。
    pub accumulated_frames: u32,
    pub dirty_rects: u32,
}

/// 一次采集会话。持有设备与 duplication，由调用方循环 `acquire`。
pub struct Duplicator {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    dup: IDXGIOutputDuplication,
    staging: Option<ID3D11Texture2D>,
    seq: u64,
    pub output_name: String,
    pub width: u32,
    pub height: u32,
}

/// 真正的一帧像素（调试用；正式管线里这层要走 GPU 转换，不许回读）。
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    /// BGRA8，紧密排列（无 RowPitch 填充）。
    pub bgra: Vec<u8>,
    pub seq: u64,
}

impl Duplicator {
    /// 打开默认输出：选第一个"挂在桌面上的"输出所在的适配器。
    pub fn open_default() -> Result<Self> {
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1()? };

        let mut ai = 0u32;
        loop {
            let adapter = match unsafe { factory.EnumAdapters1(ai) } {
                Ok(a) => a,
                Err(_) => break,
            };
            let mut oi = 0u32;
            loop {
                let output = match unsafe { adapter.EnumOutputs(oi) } {
                    Ok(o) => o,
                    Err(_) => break,
                };
                let desc = unsafe { output.GetDesc() }?;
                if desc.AttachedToDesktop.as_bool() {
                    let adapter_generic = adapter.cast::<IDXGIAdapter>()?;
                    let (device, context) = create_device(Some(&adapter_generic))?;
                    let output1 = output.cast::<IDXGIOutput1>()?;
                    let dup = unsafe { output1.DuplicateOutput(&device)? };
                    let width = (desc.DesktopCoordinates.right - desc.DesktopCoordinates.left) as u32;
                    let height =
                        (desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top) as u32;
                    return Ok(Self {
                        device,
                        context,
                        dup,
                        staging: None,
                        seq: 0,
                        output_name: wide_to_string(&desc.DeviceName),
                        width,
                        height,
                    });
                }
                oi += 1;
            }
            ai += 1;
        }

        Err(windows::core::Error::new(
            windows::Win32::Foundation::E_FAIL,
            "没有找到挂在桌面上的输出",
        ))
    }

    /// 取一帧。`Ok(None)` = 超时（桌面没变化），调用方应合成重复帧。
    pub fn acquire(&mut self, timeout_ms: u32) -> Result<Option<FrameMeta>> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        match unsafe { self.dup.AcquireNextFrame(timeout_ms, &mut info, &mut resource) } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(None),
            Err(e) => return Err(e),
        }

        let dirty_rects = self.dirty_rect_count();
        // 现在还不用纹理，直接释放；后面 L3 会把它拷进 staging/转换链。
        unsafe { self.dup.ReleaseFrame()? };

        Ok(Some(FrameMeta {
            accumulated_frames: info.AccumulatedFrames,
            dirty_rects,
        }))
    }

    fn dirty_rect_count(&self) -> u32 {
        // 注意：有的驱动/运行时下，用 size=0 + nullptr 探长度会直接返回 E_INVALIDARG，
        // 而不是 DXGI_ERROR_MORE_DATA。所以这里预分配一块缓冲直接问。
        let mut rects: Vec<RECT> = vec![unsafe { std::mem::zeroed() }; 4096]; // 64 KB
        let mut size = (rects.len() * std::mem::size_of::<RECT>()) as u32;
        let hr = unsafe {
            self.dup
                .GetFrameDirtyRects(size, rects.as_mut_ptr(), &mut size)
        };
        if std::env::var_os("RD_DEBUG").is_some() {
            eprintln!("[dirty] hr={hr:?} bytes={size}");
        }
        if hr.is_err() || size == 0 {
            return 0;
        }
        ((size as usize) / std::mem::size_of::<RECT>()) as u32
    }

    pub fn is_access_lost(err: &windows::core::Error) -> bool {
        err.code() == DXGI_ERROR_ACCESS_LOST
    }

    /// 字符串版：上层把错误转成了 String，用 HRESULT 文本判断
    pub fn is_access_lost_msg(msg: &str) -> bool {
        let lower = msg.to_ascii_lowercase();
        lower.contains("887a0026") || lower.contains("access lost") || lower.contains("access_lost")
    }

    /// 拿到 D3D11 设备裸指针（给 NVENC 的 DIRECTX 设备类型用）。
    pub fn device_ptr(&self) -> *mut core::ffi::c_void {
        self.device.as_raw()
    }

    /// 在帧有效期内执行回调：回调里可以编码/转换，结束后自动 `ReleaseFrame`。
    ///
    /// 返回 `Ok(false)` 表示超时（桌面没变化），调用方应合成重复帧。
    pub fn with_frame<F>(&mut self, timeout_ms: u32, f: F) -> std::result::Result<bool, String>
    where
        F: FnOnce(*mut core::ffi::c_void) -> std::result::Result<(), String>,
    {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        match unsafe { self.dup.AcquireNextFrame(timeout_ms, &mut info, &mut resource) } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(false),
            Err(e) => return Err(format!("AcquireNextFrame: {e}")),
        }

        let resource = match resource {
            Some(r) => r,
            None => {
                unsafe { self.dup.ReleaseFrame().map_err(|e| e.to_string())? };
                return Ok(false);
            }
        };
        let texture: ID3D11Texture2D = resource.cast().map_err(|e| e.to_string())?;
        let raw = texture.as_raw();

        let outcome = f(raw);
        unsafe { self.dup.ReleaseFrame().map_err(|e| e.to_string())? };
        outcome?;
        self.seq += 1;
        Ok(true)
    }

    /// 取一帧并**把像素拷下来**（走 staging texture 回读）。
    ///
    /// 这是调试路径：正式管线里像素不许回 CPU，转换要在 GPU 上做。
    pub fn grab(&mut self, timeout_ms: u32) -> Result<Option<CapturedFrame>> {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        match unsafe { self.dup.AcquireNextFrame(timeout_ms, &mut info, &mut resource) } {
            Ok(()) => {}
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => return Ok(None),
            Err(e) => return Err(e),
        }

        let resource = match resource {
            Some(r) => r,
            None => return Ok(None),
        };
        let texture: ID3D11Texture2D = resource.cast()?;

        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut desc) };

        if self.staging.is_none() {
            let mut sdesc = desc;
            sdesc.Usage = D3D11_USAGE_STAGING;
            sdesc.BindFlags = 0;
            sdesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
            sdesc.MiscFlags = 0;
            sdesc.MipLevels = 1;
            sdesc.ArraySize = 1;
            let mut staging: Option<ID3D11Texture2D> = None;
            unsafe { self.device.CreateTexture2D(&sdesc, None, Some(&mut staging))? };
            self.staging = staging;
        }
        let staging = self.staging.clone().expect("staging texture");

        let src: ID3D11Resource = texture.cast()?;
        let dst: ID3D11Resource = staging.cast()?;
        unsafe { self.context.CopyResource(&dst, &src) };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe {
            self.context
                .Map(&dst, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?
        };

        let width = desc.Width as usize;
        let height = desc.Height as usize;
        let row_pitch = mapped.RowPitch as usize;
        let mut bgra = vec![0u8; width * height * 4];
        unsafe {
            let base = mapped.pData as *const u8;
            for y in 0..height {
                std::ptr::copy_nonoverlapping(
                    base.add(y * row_pitch),
                    bgra.as_mut_ptr().add(y * width * 4),
                    width * 4,
                );
            }
            self.context.Unmap(&dst, 0);
        }

        unsafe { self.dup.ReleaseFrame()? };

        self.seq += 1;
        Ok(Some(CapturedFrame {
            width: width as u32,
            height: height as u32,
            bgra,
            seq: self.seq,
        }))
    }
}

/// 采集统计。`repeat_ratio` 高说明桌面基本不动，必须靠重复帧喂编码器。
#[derive(Debug, Default)]
pub struct CaptureReport {
    pub frames: u64,
    pub timeouts: u64,
    pub coalesced: u64,
    pub dirty_rects: u64,
    pub elapsed_ms: f64,
    pub intervals_ms: Vec<f64>,
}

impl CaptureReport {
    pub fn fps(&self) -> f64 {
        if self.elapsed_ms <= 0.0 {
            return 0.0;
        }
        self.frames as f64 * 1000.0 / self.elapsed_ms
    }

    pub fn interval_avg(&self) -> f64 {
        if self.intervals_ms.is_empty() {
            return 0.0;
        }
        self.intervals_ms.iter().sum::<f64>() / self.intervals_ms.len() as f64
    }

    pub fn interval_max(&self) -> f64 {
        self.intervals_ms.iter().cloned().fold(0.0, f64::max)
    }

    pub fn dirty_avg(&self) -> f64 {
        if self.frames == 0 {
            return 0.0;
        }
        self.dirty_rects as f64 / self.frames as f64
    }
}

/// 跑一段采集，统计到底出不出帧、帧间隔多稳、桌面动不动。
/// 采集故障恢复：ACCESS_LOST 后有序退避重建，超过上限就放弃（#7）
#[derive(Debug, Default)]
pub struct Recovery {
    failures: u32,
}

impl Recovery {
    pub const MAX: u32 = 5;

    pub fn new() -> Self {
        Self::default()
    }

    /// 记一次失败，返回建议的退避时间；`None` 表示已经反复失败，应放弃
    pub fn on_failure(&mut self) -> Option<std::time::Duration> {
        self.failures += 1;
        if self.failures > Self::MAX {
            return None;
        }
        let shift = (self.failures - 1).min(4);
        Some(std::time::Duration::from_millis(100u64 << shift))
    }

    pub fn on_success(&mut self) {
        self.failures = 0;
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::Recovery;
    use std::time::Duration;

    #[test]
    fn backoff_grows_then_gives_up() {
        let mut r = Recovery::new();
        assert_eq!(r.on_failure(), Some(Duration::from_millis(100)));
        assert_eq!(r.on_failure(), Some(Duration::from_millis(200)));
        assert_eq!(r.on_failure(), Some(Duration::from_millis(400)));
        assert_eq!(r.on_failure(), Some(Duration::from_millis(800)));
        assert_eq!(r.on_failure(), Some(Duration::from_millis(1600)));
        assert_eq!(r.on_failure(), None, "超过上限应放弃");
    }

    #[test]
    fn success_resets() {
        let mut r = Recovery::new();
        r.on_failure();
        r.on_failure();
        r.on_success();
        assert_eq!(r.failures(), 0);
        assert_eq!(r.on_failure(), Some(Duration::from_millis(100)));
    }
}
pub fn capture_report(frames: u64, timeout_ms: u32) -> Result<CaptureReport> {
    let mut d = Duplicator::open_default()?;
    println!(
        "capturing {} from {} ({}x{})",
        frames, d.output_name, d.width, d.height
    );

    let mut report = CaptureReport::default();
    let started = Instant::now();
    let mut last_frame_at: Option<Instant> = None;

    while report.frames < frames {
        match d.acquire(timeout_ms) {
            Ok(Some(meta)) => {
                report.frames += 1;
                report.coalesced += meta.accumulated_frames.saturating_sub(1) as u64;
                report.dirty_rects += meta.dirty_rects as u64;
                let now = Instant::now();
                if let Some(prev) = last_frame_at {
                    report
                        .intervals_ms
                        .push((now - prev).as_secs_f64() * 1000.0);
                }
                last_frame_at = Some(now);
            }
            Ok(None) => report.timeouts += 1,
            Err(e) if Duplicator::is_access_lost(&e) => {
                // 全屏切换/分辨率变化/热插拔：重建，不崩。
                d = Duplicator::open_default()?;
                report.timeouts += 1;
            }
            Err(e) => return Err(e),
        }
        if started.elapsed().as_secs_f64() > 30.0 {
            break;
        }
    }

    report.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(report)
}
