//! BGRA → NV12 转换（D3D11 Video Processor）。
//!
//! NVENC 收 ARGB 纹理时要在内部做一次 RGB→YUV 转换，实测编码要 3.9ms。
//! 换成原生 NV12 输入理论上能省 1~1.5ms。
//!
//! NV12 纹理不能用 UAV 写，但 D3D11 的视频处理器（VideoProcessorBlt）可以
//! 直接把 BGRA 转成 NV12，这是微软的标准做法，且是硬件加速的。

use windows::core::Interface;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;

pub struct Nv12Conv {
    vdevice: ID3D11VideoDevice,
    vctx: ID3D11VideoContext,
    processor: ID3D11VideoProcessor,
    enumerator: ID3D11VideoProcessorEnumerator,
    out_tex: ID3D11Texture2D,
    out_view: ID3D11VideoProcessorOutputView,
    in_view: Option<(usize, ID3D11VideoProcessorInputView)>,
    w: u32,
    h: u32,
}

impl Nv12Conv {
    pub fn new(device: &ID3D11Device, w: u32, h: u32) -> Result<Self, String> {
        unsafe {
            let vdevice: ID3D11VideoDevice = device.cast().map_err(|e| format!("VideoDevice: {e}"))?;
            let ctx: ID3D11DeviceContext = device.GetImmediateContext().map_err(|e| format!("ImmediateContext: {e}"))?;
            let vctx: ID3D11VideoContext = ctx.cast().map_err(|e| format!("VideoContext: {e}"))?;

            let cdesc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                InputFrameRate: DXGI_RATIONAL {
                    Numerator: 60,
                    Denominator: 1,
                },
                InputWidth: w,
                InputHeight: h,
                OutputFrameRate: DXGI_RATIONAL {
                    Numerator: 60,
                    Denominator: 1,
                },
                OutputWidth: w,
                OutputHeight: h,
                Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
            };
            let enumerator = vdevice
                .CreateVideoProcessorEnumerator(&cdesc)
                .map_err(|e| format!("CreateVideoProcessorEnumerator: {e}"))?;

            let processor = vdevice
                .CreateVideoProcessor(&enumerator, 0)
                .map_err(|e| format!("CreateVideoProcessor: {e}"))?;

            // 输出：NV12 纹理，必须能当 render target
            let tdesc = D3D11_TEXTURE2D_DESC {
                Width: w,
                Height: h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut out_tex = None;
            device
                .CreateTexture2D(&tdesc, None, Some(&mut out_tex))
                .map_err(|e| format!("NV12 texture: {e}"))?;
            let out_tex = out_tex.ok_or("nv12 tex")?;

            let odesc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                ..Default::default()
            };
            let mut out_view = None;
            vdevice
                .CreateVideoProcessorOutputView(&out_tex, &enumerator, &odesc, Some(&mut out_view))
                .map_err(|e| format!("OutputView: {e}"))?;

            Ok(Self {
                vdevice,
                vctx,
                processor,
                enumerator,
                out_tex,
                out_view: out_view.ok_or("out view")?,
                in_view: None,
                w,
                h,
            })
        }
    }

    pub fn nv12_texture(&self) -> &ID3D11Texture2D {
        &self.out_tex
    }

    /// 把 BGRA 纹理转成 NV12（结果在 self.nv12_texture()）。
    pub fn convert(&mut self, src: &ID3D11Texture2D) -> Result<(), String> {
        unsafe {
            let key = src.as_raw() as usize;
            let need_new = match &self.in_view {
                Some((k, _)) => *k != key,
                None => true,
            };
            if need_new {
                let idesc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    FourCC: 0,
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    ..Default::default()
                };
                let mut iv = None;
                self.vdevice
                    .CreateVideoProcessorInputView(src, &self.enumerator, &idesc, Some(&mut iv))
                    .map_err(|e| format!("InputView: {e}"))?;
                self.in_view = Some((key, iv.ok_or("in view")?));
            }

            let stream = D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: windows::core::BOOL(1),
                OutputIndex: 0,
                InputFrameOrField: 0,
                PastFrames: 0,
                FutureFrames: 0,
                ppPastSurfaces: std::ptr::null_mut(),
                pInputSurface: std::mem::ManuallyDrop::new(Some(
                    self.in_view.as_ref().unwrap().1.clone(),
                )),
                ppFutureSurfaces: std::ptr::null_mut(),
                ..Default::default()
            };
            self.vctx
                .VideoProcessorBlt(
                    &self.processor,
                    &self.out_view,
                    0,
                    &[stream],
                )
                .map_err(|e| format!("VideoProcessorBlt: {e}"))?;
            let _ = (self.w, self.h);
        }
        Ok(())
    }
}
