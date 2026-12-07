//! D3D11 呈现：YUV 上传 → shader 转 RGB 并缩放 → SwapChain 上屏。
//!
//! 动机：接收端原来用 CPU 做 YUV→RGBA 和缩放，1080p 缩到窗口大小要 8~14ms，
//! 60fps 的 16.6ms 预算被吃掉大半。搬到 GPU 后这段接近 0，只剩上传和 Present。
//!
//! 解码仍然用 openh264（2~3ms，够快），只换掉"转换+缩放+绘制"这三步。

use windows::core::Interface;
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::Graphics::Dxgi::IDXGIDevice1;

const SHADER: &str = r#"
Texture2D<float>  texY  : register(t0);
Texture2D<float2> texUV : register(t1);
SamplerState      samp  : register(s0);

struct VSOut { float4 pos : SV_Position; float2 uv : TEXCOORD0; };

VSOut vs_main(uint id : SV_VertexID) {
    VSOut o;
    float2 p = float2((id << 1) & 2, id & 2);
    o.uv  = float2(p.x, 1.0 - p.y);
    o.pos = float4(p.x * 2.0 - 1.0, 1.0 - p.y * 2.0, 0.0, 1.0);
    return o;
}

float4 ps_main(VSOut i) : SV_Target {
    float y = texY.Sample(samp, i.uv).r;
    float2 c = texUV.Sample(samp, i.uv).rg;
    // BT.601 limited range：Y 归一到 0..1（16..235），色度归一到 -0.5..0.5（16..240）
    float yy = (y * 255.0 - 16.0) / 219.0;
    float2 d = (c * 255.0 - 128.0) / 224.0;
    float r = yy + 1.596 * d.y;
    float g = yy - 0.391 * d.x - 0.813 * d.y;
    float b = yy + 2.018 * d.x;
    return float4(saturate(float3(r, g, b)), 1.0);
}
"#;

pub struct GpuPresenter {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    swapchain: IDXGISwapChain1,
    vs: ID3D11VertexShader,
    ps: ID3D11PixelShader,
    layout: ID3D11InputLayout,
    tex_y: Option<ID3D11Texture2D>,
    tex_uv: Option<ID3D11Texture2D>,
    view_y: Option<ID3D11ShaderResourceView>,
    view_uv: Option<ID3D11ShaderResourceView>,
    sampler: ID3D11SamplerState,
    w: u32,
    h: u32,
    hwnd: windows::Win32::Foundation::HWND,
    /// swapchain 后台缓冲的实际尺寸（窗口大小），与帧尺寸无关
    sw: u32,
    sh: u32,
}

fn compile(src: &str, entry: &str, target: &str) -> Result<ID3DBlob, String> {
    use windows::Win32::Graphics::Direct3D::Fxc::{D3DCompile, D3DCOMPILE_OPTIMIZATION_LEVEL3};
    let mut blob = None;
    let mut err = None;
    unsafe {
        D3DCompile(
            src.as_ptr() as *const core::ffi::c_void,
            src.len(),
            None,
            None,
            None,
            windows::core::PCSTR(entry.as_ptr()),
            windows::core::PCSTR(target.as_ptr()),
            D3DCOMPILE_OPTIMIZATION_LEVEL3,
            0,
            &mut blob,
            Some(&mut err),
        )
        .map_err(|e| {
            let msg = err
                .as_ref()
                .map(|b| {
                    let p = b.GetBufferPointer() as *const u8;
                    let n = b.GetBufferSize();
                    String::from_utf8_lossy(std::slice::from_raw_parts(p, n)).to_string()
                })
                .unwrap_or_default();
            format!("D3DCompile[{entry}]: {e} {msg}")
        })?;
    }
    blob.ok_or_else(|| "编译结果为空".to_string())
}

fn blob_bytes(b: &ID3DBlob) -> &[u8] {
    unsafe {
        std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize())
    }
}

impl GpuPresenter {
    pub fn new(hwnd: windows::Win32::Foundation::HWND, w: u32, h: u32) -> Result<Self, String> {
        unsafe {
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            let flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                windows::Win32::Foundation::HMODULE::default(),
                flags,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice: {e}"))?;
            let device = device.ok_or("device 为空")?;
            let context = context.ok_or("context 为空")?;

            // SwapChain
            let dxgi_device: IDXGIDevice = device.cast().map_err(|e| e.to_string())?;
            // 默认允许 3 帧排队，远控场景下等于白送 2 帧延迟
            if let Ok(d1) = dxgi_device.cast::<IDXGIDevice1>() {
                let _ = d1.SetMaximumFrameLatency(1);
            }
            let adapter = dxgi_device.GetAdapter().map_err(|e| e.to_string())?;
            let factory: IDXGIFactory2 = adapter.GetParent().map_err(|e| e.to_string())?;

            let desc = DXGI_SWAP_CHAIN_DESC1 {
                Width: w,
                Height: h,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
                BufferCount: 2,
                Scaling: DXGI_SCALING_STRETCH,
                SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
                AlphaMode: DXGI_ALPHA_MODE_IGNORE,
                Flags: DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING.0 as u32,
                Stereo: windows::core::BOOL(0),
            };
            let swapchain = factory
                .CreateSwapChainForHwnd(&device, hwnd, &desc, None, None)
                .map_err(|e| format!("CreateSwapChainForHwnd: {e}"))?;

            // 着色器
            let vs_blob = compile(SHADER, "vs_main\0", "vs_4_0\0")?;
            let ps_blob = compile(SHADER, "ps_main\0", "ps_4_0\0")?;
            let mut vs = None;
            device
                .CreateVertexShader(blob_bytes(&vs_blob), None, Some(&mut vs))
                .map_err(|e| format!("CreateVertexShader: {e}"))?;
            let mut ps = None;
            device
                .CreatePixelShader(blob_bytes(&ps_blob), None, Some(&mut ps))
                .map_err(|e| format!("CreatePixelShader: {e}"))?;
            let mut layout = None;
            device
                .CreateInputLayout(&[], blob_bytes(&vs_blob), Some(&mut layout))
                .map_err(|e| format!("CreateInputLayout: {e}"))?;

            // 采样器：线性，用于缩放
            let samp_desc = D3D11_SAMPLER_DESC {
                Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR,
                AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
                AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
                AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
                ComparisonFunc: D3D11_COMPARISON_NEVER,
                MaxLOD: f32::MAX,
                ..Default::default()
            };
            let mut sampler = None;
            device
                .CreateSamplerState(&samp_desc, Some(&mut sampler))
                .map_err(|e| format!("CreateSamplerState: {e}"))?;

            Ok(Self {
                device,
                context,
                swapchain,
                vs: vs.ok_or("vs")?,
                ps: ps.ok_or("ps")?,
                layout: layout.ok_or("layout")?,
                tex_y: None,
                tex_uv: None,
                view_y: None,
                view_uv: None,
                sampler: sampler.ok_or("sampler")?,
                w: 0,
                h: 0,
                hwnd,
                sw: w,
                sh: h,
            })
        }
    }

    /// 确保 Y/UV 两张动态纹理的尺寸与帧一致。
    fn ensure_textures(&mut self, fw: u32, fh: u32) -> Result<(), String> {
        if self.w == fw && self.h == fh && self.tex_y.is_some() {
            return Ok(());
        }
        unsafe {
            let mk = |format: DXGI_FORMAT, w: u32, h: u32| -> Result<ID3D11Texture2D, String> {
                let desc = D3D11_TEXTURE2D_DESC {
                    Width: w,
                    Height: h,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: format,
                    SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                    Usage: D3D11_USAGE_DYNAMIC,
                    BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                    CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                    MiscFlags: 0,
                };
                let mut tex = None;
                self.device
                    .CreateTexture2D(&desc, None, Some(&mut tex))
                    .map_err(|e| format!("CreateTexture2D: {e}"))?;
                tex.ok_or_else(|| "纹理为空".to_string())
            };
            self.tex_y = Some(mk(DXGI_FORMAT_R8_UNORM, fw, fh)?);
            self.tex_uv = Some(mk(DXGI_FORMAT_R8G8_UNORM, fw / 2, fh / 2)?);

            let mut view = None;
            self.device
                .CreateShaderResourceView(self.tex_y.as_ref().unwrap(), None, Some(&mut view))
                .map_err(|e| e.to_string())?;
            self.view_y = view;
            let mut view = None;
            self.device
                .CreateShaderResourceView(self.tex_uv.as_ref().unwrap(), None, Some(&mut view))
                .map_err(|e| e.to_string())?;
            self.view_uv = view;
            self.w = fw;
            self.h = fh;
        }
        Ok(())
    }

    /// 上传一帧 YUV 并呈现。
    pub fn present_yuv(
        &mut self,
        y: &[u8],
        y_stride: usize,
        u: &[u8],
        v: &[u8],
        uv_stride: usize,
        fw: u32,
        fh: u32,
    ) -> Result<(), String> {
        self.ensure_textures(fw, fh)?;
        // 窗口尺寸变了就重建后台缓冲，否则画面被拉伸或裁切
        unsafe {
            let mut rc = windows::Win32::Foundation::RECT::default();
            let _ = windows::Win32::UI::WindowsAndMessaging::GetClientRect(self.hwnd, &mut rc);
            let cw = (rc.right - rc.left).max(1) as u32;
            let chh = (rc.bottom - rc.top).max(1) as u32;
            if cw != self.sw || chh != self.sh {
                let _ = self.context.OMSetRenderTargets(None, None);
                self.swapchain
                    .ResizeBuffers(
                        0,
                        cw,
                        chh,
                        DXGI_FORMAT_UNKNOWN,
                        DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING,
                    )
                    .map_err(|e| format!("ResizeBuffers: {e}"))?;
                self.sw = cw;
                self.sh = chh;
            }
        }
        unsafe {
            let ctx = &self.context;
            // 上传 Y
            {
                let tex = self.tex_y.as_ref().unwrap();
                let mut map = D3D11_MAPPED_SUBRESOURCE::default();
                ctx.Map(tex, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut map))
                    .map_err(|e| format!("Map Y: {e}"))?;
                let dst = map.pData as *mut u8;
                for row in 0..fh as usize {
                    std::ptr::copy_nonoverlapping(
                        y.as_ptr().add(row * y_stride),
                        dst.add(row * map.RowPitch as usize),
                        fw as usize,
                    );
                }
                ctx.Unmap(tex, 0);
            }
            // 上传 UV（交错成 R8G8）
            {
                let tex = self.tex_uv.as_ref().unwrap();
                let mut map = D3D11_MAPPED_SUBRESOURCE::default();
                ctx.Map(tex, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut map))
                    .map_err(|e| format!("Map UV: {e}"))?;
                let dst = map.pData as *mut u8;
                let cw = (fw / 2) as usize;
                let chh = (fh / 2) as usize;
                for row in 0..chh {
                    let drow = dst.add(row * map.RowPitch as usize);
                    let urow = u.as_ptr().add(row * uv_stride);
                    let vrow = v.as_ptr().add(row * uv_stride);
                    for col in 0..cw {
                        *drow.add(col * 2) = *urow.add(col);
                        *drow.add(col * 2 + 1) = *vrow.add(col);
                    }
                }
                ctx.Unmap(tex, 0);
            }

            // 画
            let mut rtv = None;
            let back: ID3D11Texture2D = self.swapchain.GetBuffer(0).map_err(|e| e.to_string())?;
            self.device
                .CreateRenderTargetView(&back, None, Some(&mut rtv))
                .map_err(|e| e.to_string())?;
            let rtv = rtv.ok_or("rtv")?;
            ctx.OMSetRenderTargets(Some(&[Some(rtv.clone())]), None);
            ctx.RSSetViewports(Some(&[D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: self.sw as f32,
                Height: self.sh as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            }]));
            ctx.IASetInputLayout(&self.layout);
            ctx.VSSetShader(&self.vs, None);
            ctx.PSSetShader(&self.ps, None);
            ctx.PSSetShaderResources(0, Some(&[self.view_y.clone(), self.view_uv.clone()]));
            ctx.PSSetSamplers(0, Some(&[Some(self.sampler.clone())]));
            ctx.Draw(3, 0);
            // 不开垂直同步、允许撕裂：远控要的是最低延迟而不是最好观感。
            // Present(1) 会等一帧垂直同步（最多 16.7ms），那比整个解码还贵。
            self.swapchain
                .Present(0, DXGI_PRESENT_ALLOW_TEARING)
                .ok()
                .map_err(|e| format!("Present: {e}"))?;
        }
        Ok(())
    }

    fn swapchain_size(&self) -> (u32, u32) {
        unsafe {
            let d = self.swapchain.GetDesc();
            let _ = d;
            (self.w, self.h)
        }
    }
}
