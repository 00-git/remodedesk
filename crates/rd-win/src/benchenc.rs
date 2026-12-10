//! 编码性能基准：用合成运动画面测 NVENC，不受桌面内容影响。
//!
//! 之前所有编码测量都被"桌面是静止还是复杂"干扰，同一份代码能测出 1ms 和 8ms。
//! 这个基准每帧都往纹理里写不同的像素，保证编码器一直处理"有内容"的帧。

use windows::core::Interface;
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;

/// 跑 `frames` 帧，返回 (平均ms, p50ms, p95ms, 平均包大小)。
pub fn run(width: u32, height: u32, fps: u32, frames: u32, kbps: u32, use_nv12: bool) -> Result<(f64, f64, f64, f64), String> {
    unsafe {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        D3D11CreateDevice(
            None,
            D3D_DRIVER_TYPE_HARDWARE,
            windows::Win32::Foundation::HMODULE::default(),
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None,
            D3D11_SDK_VERSION,
            Some(&mut device),
            None,
            Some(&mut context),
        )
        .map_err(|e| format!("D3D11CreateDevice: {e}"))?;
        let device = device.ok_or("device")?;
        let context = context.ok_or("context")?;

        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut tex: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&desc, None, Some(&mut tex))
            .map_err(|e| format!("CreateTexture2D: {e}"))?;
        let tex = tex.ok_or("tex")?;

        let mut enc = super::nvenc::NvencEncoder::open(
            device.as_raw() as *mut core::ffi::c_void,
            width,
            height,
            fps,
            kbps * 1000,
            super::nvenc::Codec::H264,
            120,
        )
        .map_err(|e| format!("nvenc open: {e}"))?;
        let mut conv = if use_nv12 {
            Some(super::vconv::Nv12Conv::new(&device, width, height)?)
        } else {
            None
        };
        if conv.is_some() {
            enc.set_nv12_input(true);
        }

        // 预生成几帧内容轮换，避免每帧都重新算一遍像素
        let stride = (width * 4) as usize;
        let npanes = 8usize;
        let mut panes: Vec<Vec<u8>> = Vec::with_capacity(npanes);
        for k in 0..npanes {
            let mut buf = vec![0u8; stride * height as usize];
            for y in 0..height as usize {
                for x in 0..width as usize {
                    let i = y * stride + x * 4;
                    // 每帧整体平移，保证和上一帧差异明显（模拟真实画面变化）
                    let v = ((x + k * 40) % 256) as u8;
                    buf[i] = v;
                    buf[i + 1] = ((y * 2 + k * 17) % 256) as u8;
                    buf[i + 2] = ((x ^ y) as u8).wrapping_add(k as u8 * 23);
                    buf[i + 3] = 255;
                }
            }
            panes.push(buf);
        }

        let mut times = Vec::with_capacity(frames as usize);
        let mut dec_times: Vec<f64> = Vec::with_capacity(frames as usize);
        let mut dec: Option<openh264::decoder::Decoder> = None;
        let mut bytes = 0u64;
        for f in 0..frames {
            let pane = &panes[(f as usize) % npanes];
            // 直接 UpdateSubresource，不需要 staging 纹理（也避免每帧创建对象）
            context.UpdateSubresource(
                &tex,
                0,
                None,
                pane.as_ptr() as *const core::ffi::c_void,
                stride as u32,
                0,
            );
            let t0 = std::time::Instant::now();
            // NV12 路径：先在 GPU 上把 BGRA 转成 NV12，再喂编码器
            let src = match conv.as_mut() {
                Some(c) => {
                    c.convert(&tex)?;
                    c.nv12_texture().as_raw() as *mut core::ffi::c_void
                }
                None => tex.as_raw() as *mut core::ffi::c_void,
            };
            let out = enc.encode(src, f % 120 == 0)?;
            times.push(t0.elapsed().as_secs_f64() * 1000.0);
            bytes += out.data.len() as u64;

            // 同时量一下软件解码（openh264）的耗时：判断 4K 是否必须上硬解
            if dec.is_none() {
                dec = Some(openh264::decoder::Decoder::new().map_err(|e| format!("decoder: {e}"))?);
            }
            if let Some(d) = dec.as_mut() {
                let td = std::time::Instant::now();
                let mut ok = false;
                for nal in openh264::nal_units(&out.data) {
                    if let Ok(Some(_frame)) = d.decode(nal) {
                        ok = true;
                    }
                }
                if ok {
                    dec_times.push(td.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }

        // 丢掉前 10 帧（冷启动、着色器预热）
        let skip = (times.len() / 10).min(20);
        let mut t = times.split_off(skip);
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let avg = t.iter().sum::<f64>() / t.len().max(1) as f64;
        let p50 = t[t.len() / 2];
        let p95 = t[(t.len() as f64 * 0.95) as usize % t.len().max(1)];
        let avg_bytes = bytes as f64 / frames as f64;
        if !dec_times.is_empty() {
            dec_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let davg = dec_times.iter().sum::<f64>() / dec_times.len() as f64;
            let dp50 = dec_times[dec_times.len() / 2];
            println!(
                "decode(软件): avg {davg:.2}ms  p50 {dp50:.2}ms  n={}",
                dec_times.len()
            );
        }
        Ok((avg, p50, p95, avg_bytes))
    }
}
