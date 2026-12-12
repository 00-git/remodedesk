//! 采集、编码、解码、截图相关的调试命令。


use rd_core::proto::{Header, MsgKind};
use rd_core::traits::Capturer;
use rd_win::WindowsCapturer;

pub fn decode_file(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    use openh264::decoder::Decoder;
    use openh264::formats::YUVSource;
    let data = std::fs::read(path)?;
    let mut dec = Decoder::new()?;
    let (mut nals, mut some, mut none, mut err) = (0, 0, 0, 0);
    let mut last_dim = (0, 0);
    let mut last_rgb: Vec<u8> = Vec::new();
    for nal in openh264::nal_units(&data) {
        nals += 1;
        match dec.decode(nal) {
            Ok(Some(yuv)) => {
                some += 1;
                last_dim = yuv.dimensions();
                let (w, h) = last_dim;
                last_rgb.resize(w * h * 3, 0);
                yuv.write_rgb8(&mut last_rgb);
            }
            Ok(None) => none += 1,
            Err(_) => err += 1,
        }
    }
    println!(
        "nals={nals} some={some} none={none} err={err} last={}x{}",
        last_dim.0, last_dim.1
    );

    // 可选：把最后一帧存成 BMP，方便肉眼确认画面（调试用）
    if let Some(out) = std::env::args().nth(3) {
        let (w, h) = last_dim;
        if w > 0 && h > 0 {
            write_bmp(&out, w, h, &last_rgb)?;
            println!("saved {out}");
        }
    }
    Ok(())
}

/// 写一个 24 位 BMP（自下而上、每行 4 字节对齐）。
pub fn write_bmp(path: &str, w: usize, h: usize, rgb: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let row_raw = w * 3;
    let pad = (4 - row_raw % 4) % 4;
    let row = row_raw + pad;
    let size = 54 + row * h;
    let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
    f.write_all(b"BM")?;
    f.write_all(&(size as u32).to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&54u32.to_le_bytes())?;
    f.write_all(&40u32.to_le_bytes())?;
    f.write_all(&(w as i32).to_le_bytes())?;
    f.write_all(&(h as i32).to_le_bytes())?;
    f.write_all(&1u16.to_le_bytes())?;
    f.write_all(&24u16.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&((row * h) as u32).to_le_bytes())?;
    f.write_all(&2835u32.to_le_bytes())?;
    f.write_all(&2835u32.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    f.write_all(&0u32.to_le_bytes())?;
    for y in (0..h).rev() {
        let rowdata = &rgb[y * row_raw..(y + 1) * row_raw];
        for px in rowdata.chunks_exact(3) {
            f.write_all(&[px[2], px[1], px[0]])?;
        }
        if pad > 0 {
            f.write_all(&vec![0u8; pad])?;
        }
    }
    Ok(())
}

/// 虚拟显示器的配置契约：驱动启动时读这个文件决定建什么样的显示器。
pub fn display_config_path() -> std::path::PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    std::path::PathBuf::from(base).join("remodedesk").join("display.json")
}

pub fn display(sub: &str, arg: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let path = display_config_path();
    match sub {
        "show" => {
            if path.exists() {
                println!("{}", std::fs::read_to_string(&path)?);
            } else {
                println!("(未配置，默认 1920x1080@60)");
            }
        }
        "set" => {
            let spec = arg.ok_or("用法: rd display set 1920x1080@144")?;
            // 解析 WxH@Hz
            let (size, hz) = spec
                .split_once('@')
                .map(|(a, b)| (a.to_string(), b.parse::<u32>().unwrap_or(60)))
                .unwrap_or((spec.clone(), 60));
            let (w, h) = size
                .split_once('x')
                .map(|(a, b)| (a.parse::<u32>().unwrap_or(1920), b.parse::<u32>().unwrap_or(1080)))
                .unwrap_or((1920, 1080));

            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let json = format!(
                "{{\n  \"width\": {w},\n  \"height\": {h},\n  \"refresh\": {hz}\n}}\n"
            );
            std::fs::write(&path, json)?;
            println!("写入 {} → {w}x{h}@{hz}", path.display());
            println!("驱动重新加载后生效");
        }
        other => return Err(format!("未知子命令: {other}（可用 set / show）").into()),
    }
    Ok(())
}

pub fn recv(port: u16, path: &str, want: u64) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;

    let mut r = rd_net::UdpReceiver::bind(port)?;
    let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
    println!("listening udp/{port} -> {path} (want {want} frames)");

    let started = std::time::Instant::now();
    let mut n = 0u64;
    let mut bytes = 0u64;
    let mut gaps = 0u64;
    let mut prev_seq: Option<u32> = None;
    let mut last_frame_at: Option<std::time::Instant> = None;
    let mut keyframes = 0u64;
    let _audio_frames = 0u64;
    let mut synced = false; // 收到第一个关键帧之前，写出去也是废的
    let mut printed_first = false;
    let mut last_req = std::time::Instant::now();

    loop {
        if n >= want {
            break;
        }
        // 还没同步就主动要 IDR，不要傻等发送端的定期关键帧
        if !synced && last_req.elapsed().as_millis() > 300 {
            let _ = r.request_keyframe();
            last_req = std::time::Instant::now();
            println!("  -> requested keyframe");
        }
        match r.recv_frame()? {
            Some(f) => {
                if !printed_first {
                    printed_first = true;
                    println!(
                        "  first frame: seq={} keyframe={} {}B",
                        f.seq,
                        f.keyframe,
                        f.data.len()
                    );
                }
                if f.keyframe {
                    keyframes += 1;
                    println!("  IDR seq={} {}B", f.seq, f.data.len());
                }
                if !synced {
                    if !f.keyframe {
                        // 没有 SPS/PPS/IDR 的流无法解码，直接丢
                        continue;
                    }
                    synced = true;
                    println!("  synced at seq={}", f.seq);
                }
                if let Some(p) = prev_seq {
                    if f.seq > p + 1 {
                        gaps += (f.seq - p - 1) as u64;
                    }
                }
                prev_seq = Some(f.seq);
                out.write_all(&f.data)?;
                bytes += f.data.len() as u64;
                n += 1;
                last_frame_at = Some(std::time::Instant::now());
            }
            None => {
                let idle = last_frame_at.map(|t| t.elapsed().as_secs());
                if n == 0 && started.elapsed().as_secs() > 15 {
                    return Err("15 秒没收到任何帧".into());
                }
                if let Some(idle) = idle {
                    if idle > 5 {
                        break; // 发端停了
                    }
                }
            }
        }
    }
    out.flush()?;

    let secs = started.elapsed().as_secs_f64();
    println!("\n--- recv report ---");
    println!("frames     : {n}");
    println!("bytes      : {bytes} ({:.1} KB/frame)", bytes as f64 / n.max(1) as f64 / 1024.0);
    println!("packets    : {} ", r.packets_recv);
    println!("rx bytes   : {}", r.bytes_recv);
    println!("seq gaps   : {gaps}");
    println!("keyframes  : {keyframes}");
    println!("dropped    : {}", r.asm.dropped_incomplete);
    println!("elapsed    : {secs:.2}s ({:.1} fps)", n as f64 / secs);
    println!("-> {path}");
    Ok(())
}

pub fn encode(path: &str, frames: u64, kbps: u32) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;

    let _ = rd_win::power::keep_awake();
    let mut opened = None;
    for attempt in 1..=8 {
        match rd_win::dxgi::Duplicator::open_default() {
            Ok(x) => {
                opened = Some(x);
                break;
            }
            Err(e) => {
                if attempt == 1 {
                    println!("  capture 打不开（{e}），尝试唤醒显示器");
                }
                rd_win::power::wake_display();
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
    }
    let mut d = opened.ok_or("采集失败：被控端屏幕关闭或已锁屏，读不到桌面")?;
    println!("capture : {} ({}x{})", d.output_name, d.width, d.height);

    // 丢首帧：DuplicateOutput 之后第一帧是黑的（实测）
    let _ = d.with_frame(200, |_tex| Ok(()))?;

    let mut enc = rd_win::nvenc::NvencEncoder::open(
        d.device_ptr(),
        d.width,
        d.height,
        60,
        kbps * 1000,
        rd_win::nvenc::Codec::H264,
        120,
    )
    .map_err(|e| format!("encoder open 失败: {e}"))?;

    let file = std::fs::File::create(path)?;
    let mut out = std::io::BufWriter::new(file);

    let started = std::time::Instant::now();
    let mut n = 0u64;
    let mut bytes = 0u64;
    let mut keyframes = 0u64;
    let mut last_len = 0u64;
    let mut last_key = false;

    while n < frames {
        let got = d.with_frame(16, |tex| {
            let f = enc.encode(tex, n % 60 == 0)?;
            out.write_all(&f.data).map_err(|e| e.to_string())?;
            last_len = f.data.len() as u64;
            last_key = f.keyframe;
            Ok(())
        })?;

        if got {
            n += 1;
            bytes += last_len;
            if last_key {
                keyframes += 1;
            }
        }
    }
    out.flush()?;

    let secs = started.elapsed().as_secs_f64();
    println!("encoded : {n} frames in {secs:.2}s ({:.1} fps)", n as f64 / secs);
    println!("size    : {bytes} bytes ({:.1} KB/frame)", bytes as f64 / n as f64 / 1024.0);
    println!("keyframe: {keyframes}");
    println!("-> {path}");
    Ok(())
}

pub fn shot(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let _ = rd_win::power::keep_awake();
    let mut opened = None;
    for attempt in 1..=8 {
        match rd_win::dxgi::Duplicator::open_default() {
            Ok(x) => {
                opened = Some(x);
                break;
            }
            Err(e) => {
                if attempt == 1 {
                    println!("  capture 打不开（{e}），尝试唤醒显示器");
                }
                rd_win::power::wake_display();
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
    }
    let mut d = opened.ok_or("采集失败：被控端屏幕关闭或已锁屏，读不到桌面")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut seen = 0u32;
    loop {
        if let Some(frame) = d.grab(200)? {
            seen += 1;
            // 抽样亮度：全 0 说明拿回来的是黑帧（格式/拷贝/桌面状态问题）
            let sum: u64 = frame.bgra.iter().step_by(997).map(|&b| b as u64).sum();
            println!(
                "frame seq={} {}x{} bytes={} sample_sum={}",
                frame.seq,
                frame.width,
                frame.height,
                frame.bgra.len(),
                sum
            );
            if sum > 0 {
                save_png(&frame, path)?;
                println!("saved {path}");
                return Ok(());
            }
        }
        if std::time::Instant::now() > deadline {
            return Err(format!("5 秒内没拿到有效帧（试了 {seen} 帧，全是黑的）").into());
        }
    }
}

pub fn save_png(
    frame: &rd_win::dxgi::CapturedFrame,
    path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // BGRA -> RGBA
    let mut rgba = vec![0u8; frame.bgra.len()];
    for (i, px) in frame.bgra.chunks_exact(4).enumerate() {
        rgba[i * 4] = px[2];
        rgba[i * 4 + 1] = px[1];
        rgba[i * 4 + 2] = px[0];
        rgba[i * 4 + 3] = 255;
    }

    let file = std::fs::File::create(path)?;
    let w = std::io::BufWriter::new(file);
    let mut encoder = png::Encoder::new(w, frame.width, frame.height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(&rgba)?;
    Ok(())
}

pub fn capture(frames: u64) -> Result<(), Box<dyn std::error::Error>> {
    let report = rd_win::dxgi::capture_report(frames, 16)?;
    println!("\n--- capture report ---");
    println!("frames        {}", report.frames);
    println!("timeouts      {}", report.timeouts);
    println!("coalesced     {}", report.coalesced);
    println!("elapsed       {:.1} ms", report.elapsed_ms);
    println!("fps           {:.1}", report.fps());
    println!("interval avg  {:.2} ms", report.interval_avg());
    println!("interval max  {:.2} ms", report.interval_max());
    println!("dirty rects   {:.1} / frame", report.dirty_avg());
    Ok(())
}

pub fn displays() -> Result<(), Box<dyn std::error::Error>> {
    let adapters = rd_win::dxgi::adapter_list()?;
    println!("adapters: {}", adapters.len());
    for (i, a) in adapters.iter().enumerate() {
        println!(
            "\n[{i}] {}  vendor=0x{:04X} device=0x{:04X} vram={}MB  d3d11={}",
            a.name, a.vendor_id, a.device_id, a.vram_mb, a.d3d11_ok
        );
        if a.outputs.is_empty() {
            println!("    (no outputs)");
        }
        for o in &a.outputs {
            println!(
                "    {} {}x{} {}Hz attached={}",
                o.device_name,
                o.width,
                o.height,
                o.max_refresh_hz,
                o.attached
            );
        }
    }
    Ok(())
}

pub fn self_test() -> bool {
    let h = Header::new(MsgKind::KeyframeRequest, 0);
    if Header::parse(&h.to_bytes()) != Some(h) {
        return false;
    }
    !WindowsCapturer::new().capabilities().summary().is_empty()
}
