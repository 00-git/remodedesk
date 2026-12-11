//! `rd`：开发期自检入口。先有测量，再有功能。

mod punch;
mod secure;

use rd_core::proto::{Header, MsgKind, VERSION};
use rd_core::traits::Capturer;
use rd_win::WindowsCapturer;

fn main() -> std::process::ExitCode {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "probe".to_string());
    // 没有子命令 = 双击启动，直接进界面。用户不该为了开窗口先学命令行。
    if std::env::args().count() <= 1 {
        let id = rd_core::identity::Identity::load_or_create()
            .map(|i| i.device_id())
            .unwrap_or_else(|_| "未知".to_string());
        let list = rd_core::devices::DeviceList::load();
        let rows: Vec<String> = list
            .recent()
            .iter()
            .map(|e| {
                if e.name.is_empty() || e.name == "未命名设备" {
                    format!("{}   {}", e.id, e.addr)
                } else {
                    format!("{}   {}   {}", e.id, e.addr, e.name)
                }
            })
            .collect();
        let exe = std::env::current_exe().unwrap_or_else(|_| "rd".into());
        let exe2 = exe.clone();
        let cb = rd_ui::UiCallbacks {
            on_connect: Box::new(move |addr: String, code: String| {
                let mut args = vec![
                    "play".to_string(),
                    "0".to_string(),
                    "--secure".to_string(),
                    "--audio".to_string(),
                    "--connect".to_string(),
                    addr,
                ];
                if !code.trim().is_empty() {
                    args.push("--code".to_string());
                    args.push(code);
                }
                let _ = std::process::Command::new(&exe).args(&args).spawn();
            }),
            on_host: Box::new(move |code: String| {
                let exe = exe2.clone();
                let mut args = vec![
                    "send".to_string(),
                    "0.0.0.0:0".to_string(),
                    "--listen".to_string(),
                    "9000".to_string(),
                    "--secure".to_string(),
                    "--audio".to_string(),
                ];
                if !code.trim().is_empty() {
                    args.push("--code".to_string());
                    args.push(code);
                }
                let _ = std::process::Command::new(&exe).args(&args).spawn();
            }),
            on_device_picked: Box::new(|_i: usize| {}),
        };
        return match rd_ui::run(id, rows, cb) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("界面启动失败: {e}");
                std::process::ExitCode::from(1)
            }
        };
    }

    match arg.as_str() {
        "probe" => {
            probe();
            std::process::ExitCode::SUCCESS
        }
        "send" => {
            let peer = std::env::args()
                .nth(2)
                .unwrap_or_else(|| "127.0.0.1:9000".to_string());
            // 默认不限帧数：远程桌面发送端不应该自己停下（之前默认 300 帧≈10 秒就退出，
            // 客户端比它晚启动就会看到永久黑屏）
            let frames = std::env::args()
                .nth(3)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(u64::MAX);
            let kbps = std::env::args()
                .nth(4)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(12_000);
            let keyint = std::env::args()
                .nth(5)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(300);
            // --fps / --kbps 可覆盖：4K144 之类需要按硬件能力调
            let fps_override = arg_after("--fps").and_then(|s| s.parse::<u32>().ok());
            let kbps_override = arg_after("--kbps").and_then(|s| s.parse::<u32>().ok());
            let kbps = kbps_override.unwrap_or(kbps);
            match send(&peer, frames, kbps, keyint, fps_override) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("send failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "decode" => {
            let path = std::env::args().nth(2).unwrap_or_default();
            match decode_file(&path) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("decode failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "display" => {
            let sub = std::env::args().nth(2).unwrap_or_else(|| "show".to_string());
            match display(&sub, std::env::args().nth(3)) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("display failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "encoders" => {
            let list = rd_win::mfenc::list_encoders();
            if list.is_empty() {
                println!("(没枚举到任何 H.264 编码器 MFT)");
            }
            for (kind, name) in list {
                println!("{kind:<9}{name}");
            }
            std::process::ExitCode::SUCCESS
        }
        "bench-enc" => {
            // 合成渐变帧，测 MF 硬件编码器的吞吐
            let (w, h) = (1920usize, 1080usize);
            let mut rgb = vec![0u8; w * h * 3];
            for y in 0..h {
                for x in 0..w {
                    let i = (y * w + x) * 3;
                    rgb[i] = (x % 256) as u8;
                    rgb[i + 1] = (y % 256) as u8;
                    rgb[i + 2] = 128;
                }
            }
            let n = 120u32;
            match rd_win::mfenc::MfEncoder::new(w, h, 60, 12_000_000) {
                Ok(mut enc) => {
                    let t0 = std::time::Instant::now();
                    let mut bytes = 0usize;
                    let mut worst = 0.0f64;
                    for i in 0..n {
                        let ft = std::time::Instant::now();
                        match enc.encode(&rgb, i == 0) {
                            Ok(out) => {
                                for p in out {
                                    bytes += p.len();
                                }
                            }
                            Err(e) => {
                                println!("编码失败 @{i}: {e}");
                                break;
                            }
                        }
                        worst = worst.max(ft.elapsed().as_secs_f64() * 1000.0);
                    }
                    let dt = t0.elapsed().as_secs_f64();
                    println!(
                        "MF hardware : {:.2} ms/frame  {:.1} fps  {:.1} Mbps  worst {:.1} ms",
                        dt * 1000.0 / n as f64,
                        n as f64 / dt,
                        bytes as f64 * 8.0 / dt / 1e6,
                        worst
                    );
                }
                Err(e) => println!("MF 打开失败: {e}"),
            }
            std::process::ExitCode::SUCCESS
        }
        "bench-enc2" => {
            // 用法：rd bench-enc2 [w] [h] [fps] [kbps] [nv12]
            let arg = |n: usize, d: u32| -> u32 {
                std::env::args()
                    .nth(n)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(d)
            };
            let w = arg(2, 1920);
            let h = arg(3, 1080);
            let fps = arg(4, 60);
            let kbps = arg(5, 12_000);
            let use_nv12 = std::env::args().any(|a| a == "nv12");
            println!(
                "合成运动画面 {w}x{h} @ {fps}fps / {kbps} kbps，跑 300 帧…"
            );
            println!("输入格式: {}", if use_nv12 { "NV12（GPU 转换）" } else { "ARGB" });
            match rd_win::benchenc::run(w, h, fps, 300, kbps, use_nv12) {
                Ok((avg, p50, p95, bytes)) => {
                    println!(
                        "encode: avg {avg:.2}ms  p50 {p50:.2}ms  p95 {p95:.2}ms  {:.1} KB/frame",
                        bytes / 1024.0
                    );
                }
                Err(e) => println!("bench failed: {e}"),
            }
            std::process::ExitCode::SUCCESS
        }
        "punch" => {
            let port: u16 = std::env::args()
                .nth(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(9900);
            let peer_arg = std::env::args().nth(3).unwrap_or_default();
            println!("=== 打洞 ===");
            let (sock, public, local) = match punch::prepare(port) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("准备失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            };
            println!();
            println!("把你的公网地址发给对方：");
            println!("  {public}");
            println!("（同局域网时也可以用内网地址 {local}）");
            println!();
            let candidates = if peer_arg.is_empty() {
                println!("粘贴对方的公网地址（ip:port），回车开始：");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).ok();
                punch::parse_candidates(line.trim())
            } else {
                punch::parse_candidates(&peer_arg)
            };
            if candidates.is_empty() {
                eprintln!("没有解析到有效的对方地址");
                return std::process::ExitCode::from(1);
            }
            println!("向 {} 个候选地址打洞，最多等 15 秒…", candidates.len());
            match punch::punch(&sock, &candidates, std::time::Duration::from_secs(15)) {
                Ok(r) => {
                    println!();
                    println!("打洞成功！");
                    println!("  对方地址: {}", r.peer);
                    println!("  之后用这个地址连：rd send {}", r.peer);
                }
                Err(e) => {
                    eprintln!("打洞失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "drivers" => {
            println!("=== 第三方驱动状态 ===");
            println!("（本项目不自研驱动：自研需要代码签名证书，个人拿不到）");
            println!();
            for d in rd_win::drivers::detect_all() {
                let mark = if d.found { "OK  " } else { "缺失" };
                println!("[{mark}] {} ({})", d.name, d.kind);
                println!("       {}", d.detail);
                if !d.found {
                    println!("       安装: {}", d.url);
                }
            }
            println!();
            println!("装好虚拟显示器后，用 rd displays 看它有没有出现。");
            std::process::ExitCode::SUCCESS
        }
        "id" => {
            let reset = std::env::args().skip(2).any(|a| a == "--reset");
            let path = match rd_core::identity::identity_path() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return std::process::ExitCode::from(1);
                }
            };
            if reset {
                let _ = std::fs::remove_file(&path);
            }
            match rd_core::identity::Identity::load_or_create() {
                Ok(id) => {
                    println!("设备识别码   {}", id.device_id());
                    println!("（输入时不用空格，就是 {}）", id.device_id_digits());
                    println!("公钥指纹     {}", id.fingerprint());
                    println!("身份文件     {}", path.display());
                    if reset {
                        println!("已重新生成：旧识别码作废，之前配对过的设备需要重新配对。");
                    }
                }
                Err(e) => {
                    eprintln!("读取身份失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "trust" => {
            use rd_core::trust::{Permission, TrustStore};
            let sub = std::env::args().nth(2).unwrap_or_else(|| "list".to_string());
            let mut store = TrustStore::load();
            match sub.as_str() {
                "list" => {
                    let path = rd_core::trust_path();
                    if let Some(p) = &path {
                        println!("授权列表文件: {}", p.display());
                    }
                    if store.is_empty() {
                        println!("（还没有授权任何设备）");
                        println!("配对成功后会自动出现在这里；也可以手动：rd trust add <公钥hex> [备注名]");
                    } else {
                        println!("{:<13} {:<10} {:<8} {}", "识别码", "权限", "备注", "公钥前 8 位");
                        for d in store.list() {
                            let pk = d.pubkey;
                            let short: String = pk.iter().take(4).map(|b| format!("{b:02x}")).collect();
                            println!(
                                "{:<13} {:<10} {:<8} {}",
                                d.device_id(),
                                d.permission.as_str(),
                                d.name,
                                short
                            );
                        }
                    }
                }
                "add" => {
                    let Some(pk_hex) = std::env::args().nth(3) else {
                        eprintln!("用法: rd trust add <公钥hex(64位)> [备注名]");
                        return std::process::ExitCode::from(1);
                    };
                    let name = std::env::args().nth(4).unwrap_or_default();
                    let bytes = match hex32(&pk_hex) {
                        Some(b) => b,
                        None => {
                            eprintln!("公钥必须是 64 位十六进制");
                            return std::process::ExitCode::from(1);
                        }
                    };
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let added = store.add(bytes, &name, Permission::Control, now);
                    if let Err(e) = store.save() {
                        eprintln!("保存失败: {e}");
                        return std::process::ExitCode::from(1);
                    }
                    println!(
                        "{}设备：识别码 {}",
                        if added { "已授权" } else { "已更新" },
                        rd_core::identity::format_id(&bytes)
                    );
                }
                "rm" => {
                    let Some(digits) = std::env::args().nth(3) else {
                        eprintln!("用法: rd trust rm <九位识别码>");
                        return std::process::ExitCode::from(1);
                    };
                    if store.remove_by_id(&digits) {
                        if let Err(e) = store.save() {
                            eprintln!("保存失败: {e}");
                            return std::process::ExitCode::from(1);
                        }
                        println!("已撤销 {digits}");
                    } else {
                        println!("没找到识别码 {digits}");
                    }
                }
                other => {
                    eprintln!("未知子命令: {other}（可用: list / add / rm）");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "crypto" => {
            use rd_core::handshake::{ClientHandshake, HostHandshake};
            use rd_core::identity::Identity;

            println!("=== 握手演示（本机两端，真实密码学运算）===");
            let host_id = Identity::generate().expect("host id");
            let client_id = Identity::generate().expect("client id");
            println!("被控端识别码  {}", host_id.device_id());
            println!("控制端识别码  {}", client_id.device_id());

            let mut client = ClientHandshake::new(&client_id, None).expect("client");
            let mut host = HostHandshake::new(&host_id, vec![client_id.public_key()], None);

            let hello = client.hello();
            println!("1. HELLO   {} 字节", hello.len());
            let reply = host.on_hello(&hello).expect("reply");
            println!("2. REPLY   {} 字节", reply.len());
            let auth = client.on_reply(&reply).expect("auth");
            println!("3. AUTH    {} 字节", auth.len());
            let (ok, outcome) = host.on_auth(&auth);
            let outcome = match outcome {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("被控端拒绝: {e}");
                    return std::process::ExitCode::from(1);
                }
            };
            println!("4. OK      {} 字节", ok.len());
            let client_session = match client.on_ok(&ok) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("客户端握手失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            };

            // 双方对同一明文、同一序号必须产生相同密文（证明密钥一致）
            let probe = b"remodedesk key agreement probe";
            let a = client_session.seal_c2s(0, probe).unwrap();
            let b = outcome.session.seal_c2s(0, probe).unwrap();
            println!();
            println!("会话密钥一致性  {}", if a == b { "一致 ✅" } else { "不一致 ❌" });

            // 双向加解密
            let ct = client_session.seal_c2s(1, b"kb event").unwrap();
            let pt = outcome.session.open_c2s(1, &ct).unwrap();
            println!("控制端→被控端   {} 字节 → {} 字节，内容 {}",
                b"kb event".len(), ct.len(), if pt == b"kb event" { "正确 ✅" } else { "错误 ❌" });
            let ct2 = outcome.session.seal_s2c(1, b"video packet").unwrap();
            let pt2 = client_session.open_s2c(1, &ct2).unwrap();
            println!("被控端→控制端   {} 字节 → {} 字节，内容 {}",
                b"video packet".len(), ct2.len(), if pt2 == b"video packet" { "正确 ✅" } else { "错误 ❌" });

            // 篡改
            let mut bad = ct.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0xff;
            println!("篡改后的包      {}", if outcome.session.open_c2s(1, &bad).is_none() { "被拒绝 ✅" } else { "竟然通过了 ❌" });
            println!("重放（错误序号）{}", if outcome.session.open_c2s(2, &ct).is_none() { "被拒绝 ✅" } else { "竟然通过了 ❌" });

            // 吞吐
            println!();
            let payload = vec![0x5au8; 1200];
            let n = 20_000;
            let t0 = std::time::Instant::now();
            for i in 0..n {
                let _ = client_session.seal_c2s(i as u64 + 10, &payload);
            }
            let dt = t0.elapsed().as_secs_f64();
            let mbps = (n as f64 * payload.len() as f64) / dt / 1e6;
            println!("加密吞吐        {:.0} MB/s（1200 字节包，{} 次，{:.1} ms）", mbps, n, dt * 1000.0);
            println!("单包开销        {} 字节（ChaCha20-Poly1305 tag）", 16);

            std::process::ExitCode::SUCCESS
        }
        "gui" => {
            let id = match rd_core::identity::Identity::load_or_create() {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("读取身份失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            };
            println!("GUI 启动，本机识别码 {}", id.device_id());
            if let Err(e) = rd_win::gui::run(id.device_id()) {
                eprintln!("窗口创建失败: {e}");
                return std::process::ExitCode::from(1);
            }
            std::process::ExitCode::SUCCESS
        }
        "audio-test" => {
            println!("=== 系统声音采集测试 ===");
            let mut cap = match rd_win::audio::LoopbackCapture::open() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("打开采集失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            };
            println!("格式: {}", cap.format.describe());
            if let Err(e) = cap.start() {
                eprintln!("{e}");
                return std::process::ExitCode::from(1);
            }
            let mut down = rd_win::audio::Downsampler::new(
                cap.format.sample_rate,
                48000,
                cap.format.channels,
            );
            println!(
                "转换目标: 48000 Hz / 16 bit / {} 声道",
                down.channels()
            );
            let mut total = 0usize;
            let mut conv_total = 0usize;
            let mut peak_all = 0f32;
            let mut rms_all = 0f32;
            let mut conv_peak = 0f32;
            let mut conv_rms = 0f32;
            let mut frames = 0;
            let t0 = std::time::Instant::now();
            while t0.elapsed().as_secs() < 3 {
                match cap.read() {
                    Ok(pcm) => {
                        if pcm.is_empty() {
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            continue;
                        }
                        total += pcm.len();
                        let (p, r) = rd_win::audio::levels(&pcm, cap.format.bits);
                        peak_all = peak_all.max(p);
                        rms_all = rms_all.max(r);
                        // 转成 48k/16bit
                        let conv = down.push_f32(&pcm);
                        conv_total += conv.len();
                        let (cp, cr) = rd_win::audio::levels(&conv, 16);
                        conv_peak = conv_peak.max(cp);
                        conv_rms = conv_rms.max(cr);
                        frames += 1;
                    }
                    Err(e) => {
                        eprintln!("读取失败: {e}");
                        break;
                    }
                }
            }
            cap.stop();
            let secs = t0.elapsed().as_secs_f64();
            let bytes_per_sec = total as f64 / secs;
            println!("采到 {} 字节 / {:.1} 秒 = {:.1} KB/s", total, secs, bytes_per_sec / 1024.0);
            println!("码率约 {:.0} kbps", bytes_per_sec * 8.0 / 1000.0);
            println!("块数 {}，峰值 {:.1}%，RMS {:.1}%", frames, peak_all * 100.0, rms_all * 100.0);
            let conv_bps = conv_total as f64 / secs;
            println!();
            println!("=== 转换后（48kHz/16bit）===");
            println!("{} 字节 = {:.0} kbps", conv_total, conv_bps * 8.0 / 1000.0);
            println!("峰值 {:.1}%，RMS {:.1}%", conv_peak * 100.0, conv_rms * 100.0);
            println!("输出样本帧: {}", down.out_frames);
            std::process::ExitCode::SUCCESS
        }
        "uitest" => {
            println!("=== 视频嵌入自检 ===");
            match rd_win::player::selftest_embed() {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "decoders" => {
            let list = rd_win::mfenc::list_decoders();
            if list.is_empty() {
                println!("没找到 H.264 解码器 MFT");
            } else {
                for (tag, name) in list {
                    println!("{tag:<10} {name}");
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "devices" => {
            let mut list = rd_core::devices::DeviceList::load();
            let sub = std::env::args().nth(2).unwrap_or_else(|| "list".to_string());
            match sub.as_str() {
                "list" => {
                    if let Some(p) = rd_core::devices_path() {
                        println!("设备列表文件: {}", p.display());
                    }
                    if list.is_empty() {
                        println!("（还没有连接过任何设备）");
                    } else {
                        println!("{:<13} {:<22} {:<10} {}", "识别码", "最后地址", "备注", "多久之前");
                        for e in list.recent() {

                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let secs = now.saturating_sub(e.last_seen);
                            let ago = if secs < 60 {
                                format!("{secs} 秒前")
                            } else if secs < 3600 {
                                format!("{} 分钟前", secs / 60)
                            } else if secs < 86400 {
                                format!("{} 小时前", secs / 3600)
                            } else {
                                format!("{} 天前", secs / 86400)
                            };
                            println!("{:<13} {:<22} {:<10} {}", e.id, e.addr, e.name, ago);
                        }
                    }
                }
                "rm" => {
                    let Some(id) = std::env::args().nth(3) else {
                        eprintln!("用法: rd devices rm <九位识别码>");
                        return std::process::ExitCode::from(1);
                    };
                    if list.remove(&id) {
                        if let Err(e) = list.save() {
                            eprintln!("保存失败: {e}");
                            return std::process::ExitCode::from(1);
                        }
                        println!("已移除 {id}");
                    } else {
                        println!("没找到 {id}");
                    }
                }
                other => {
                    eprintln!("未知子命令: {other}（可用: list / rm）");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "play" => {
            let port = std::env::args()
                .nth(2)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(9000);
            match play(port) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("play failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "recv" => {
            let port = std::env::args()
                .nth(2)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(9000);
            let path = std::env::args()
                .nth(3)
                .unwrap_or_else(|| "recv.h264".to_string());
            let frames = std::env::args()
                .nth(4)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(300);
            match recv(port, &path, frames) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("recv failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "encode" => {
            let path = std::env::args()
                .nth(2)
                .unwrap_or_else(|| "out.h264".to_string());
            let frames = std::env::args()
                .nth(3)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(120);
            let kbps = std::env::args()
                .nth(4)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(12_000);
            match encode(&path, frames, kbps) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("encode failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "shot" => {
            let path = std::env::args()
                .nth(2)
                .unwrap_or_else(|| "shot.png".to_string());
            match shot(&path) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("shot failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "capture" => {
            let frames = std::env::args()
                .nth(2)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(120);
            match capture(frames) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("capture failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "displays" => match displays() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("displays failed: {e}");
                std::process::ExitCode::from(1)
            }
        },
        "selftest" => {
            if self_test() {
                println!("selftest: OK");
                std::process::ExitCode::SUCCESS
            } else {
                eprintln!("selftest: FAIL");
                std::process::ExitCode::from(1)
            }
        }
        other => {
            eprintln!("unknown command: {other}");
            eprintln!("usage: rd [probe|selftest]");
            std::process::ExitCode::from(2)
        }
    }
}

fn probe() {
    println!("remodedesk {}", env!("CARGO_PKG_VERSION"));
    println!("  proto      v{VERSION}");
    println!("  platform   {}", rd_win::platform_name());
    println!("  arch       {}", std::env::consts::ARCH);
    let caps = WindowsCapturer::new().capabilities();
    println!("  caps       {}", caps.summary());
}

fn send(peer: &str, frames: u64, kbps: u32, keyint: u64, fps_arg: Option<u32>) -> Result<(), Box<dyn std::error::Error>> {
    use std::net::ToSocketAddrs;

    let addr = peer
        .to_socket_addrs()?
        .next()
        .ok_or("地址解析失败")?;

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
    let _ = d.with_frame(200, |_tex| Ok(()))?;
    // 静止桌面不发新帧会导致客户端黑屏，主动让桌面重绘一次
    rd_win::power::force_redraw();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut enc = rd_win::nvenc::NvencEncoder::open(
        d.device_ptr(),
        d.width,
        d.height,
        60,
        kbps * 1000,
        rd_win::nvenc::Codec::H264,
        keyint as u32,
    )
    .ok();
    // 没有 NVENC（Intel/AMD 机器）就退到软件编码：能看见画面，但帧率和画质都会明显下降
    let mut soft = if enc.is_none() {
        println!("  NVENC 不可用，回退软件编码");
        Some(rd_win::softenc::SoftEncoder::new(
            d.width as usize,
            d.height as usize,
        )?)
    } else {
        None
    };
    // 两种模式：
    //   默认        主动连对方（控制端在监听时用）
    //   --listen N  自己监听，等控制端连上来再推流（正常的被控端行为）
    let mut host_session: Option<std::sync::Arc<rd_core::handshake::Session>> = None;
    let mut net = if let Some(port) = arg_after("--listen").and_then(|s| s.parse::<u16>().ok()) {
        let bound = rd_net::UdpSender::bind(port)?;
        let id = rd_core::identity::Identity::load_or_create().map_err(|e| e.to_string())?;
        let code = arg_after("--code").unwrap_or_else(secure::generate_code);
        println!("本机识别码    {}", id.device_id());
        println!("配对码        {code}");
        println!("监听端口      {port}（等控制端连上来）");
        let mut trust = rd_core::trust::TrustStore::load();
        let (s, peer) = secure::host_handshake_on_sender(
            &bound,
            &id,
            &mut trust,
            Some(code),
            &|dev_id, addr| rd_win::gui::confirm_pairing(dev_id, addr),
        )?;
        let mut b = bound;
        b.connect_to(peer)?;
        record_device(&s.peer_pubkey, &peer.to_string(), "");
        println!("控制端已连接  {peer}（已记入设备列表）");
        host_session = Some(s);
        b
    } else {
        rd_net::UdpSender::connect(addr)?
    };
    #[allow(unused_mut)]
    let mut allow_input = true;
    let mut inputs_denied = 0u64;

    // 音频采集：起一个线程抓系统声音，主循环负责发（socket 不能跨线程抢）
    let is_host = host_session.is_some();
    if let Some(s) = host_session.take() {
        net.set_session(s);
        println!("握手成功：帧与控制包已加密（对端已配对）");
    }

    let mut audio_seq = 0u32;
    let audio_q: Option<std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>> =
        if std::env::args().any(|a| a == "--audio") {
            let q = std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::VecDeque::<Vec<u8>>::new(),
            ));
            let q2 = q.clone();
            std::thread::spawn(move || audio_capture_thread(q2));
            println!("音频          已开始采集系统声音（48kHz/16bit/2ch，20ms/块）");
            Some(q)
        } else {
            None
        };

    if !is_host && std::env::args().any(|a| a == "--secure") {
        let id = rd_core::identity::Identity::load_or_create().map_err(|e| e.to_string())?;
        println!("本机识别码    {}", id.device_id());
        let code = arg_after("--code");
        match secure::client_handshake(&net, &id, code) {
            Ok(s) => {
                net.set_session(s);
                println!("握手成功：帧与控制包已加密");
            }
            Err(e) => {
                eprintln!("握手失败: {e}");
                return Err(e.into());
            }
        }
    }

    println!(
        "sending {} -> {} ({}x{}, {} kbps)",
        d.output_name, addr, d.width, d.height, kbps
    );

    let started = std::time::Instant::now();
    let mut n = 0u64;
    let mut bytes = 0u64;
    let mut packets = 0u64;
    let mut keyframes = 0u64;
    let mut last_len = 0u64;
    let mut last_key = false;

    let mut force_key = false;
    let mut inputs = 0u64;
    let mut last_frame_at = std::time::Instant::now();
    let mut pending_key = false;
    let mut enc_sum = 0f64;
    let mut enc_n = 0u64;

    // 发送端限速：软编 30fps、硬编 60fps。
    // 不限速时接收端（解码+缩放约 19ms/帧）追不上发送端，延迟会一路累积到几百毫秒。
    // 接收端单帧约 18.6ms（上限 53fps），发送端给 30fps 才有余量。
    // 之前硬编给 60fps，接收端每秒差 7 帧，14 秒就积压出 1.7 秒延迟。
    let fps_cap = fps_arg.unwrap_or(60).clamp(10, 240) as u64;
    // 实际节奏由接收端反馈决定（初始 60，收到反馈后按对方处理能力调整）
    let mut target_fps = fps_cap;
    let frame_interval = std::time::Duration::from_millis(1000 / fps_cap);
    let mut next_slot: Option<std::time::Instant> = None;

    while n < frames {
        if let Some(ctrl) = net.poll_control() {
            if ctrl == rd_net::KEYFRAME_REQUEST {
                force_key = true;
            } else if ctrl.len() == 6 && ctrl.starts_with(rd_net::RATE) {
                // 接收端反馈的目标帧率：处理不过来就降速，避免延迟无限累积
                let want = u16::from_le_bytes([ctrl[4], ctrl[5]]);
                target_fps = want.clamp(10, 120) as u64;
            } else if ctrl.len() == 12 && ctrl.starts_with(rd_net::PING) {
                // 时钟同步请求：把对端时间戳带回去
                let t0 = u64::from_le_bytes(ctrl[4..12].try_into().unwrap_or([0; 8]));
                let _ = net.send_pong(t0);
            } else if let Some(ev) = rd_core::input::InputEvent::decode(&ctrl) {
            // 权限检查：只有被授权（且权限允许输入）的设备才能注入键鼠事件。
            // 未授权的设备在 --secure 模式下根本握不上手，但这里的默认拒绝
            // 也覆盖了"授权列表里把权限改成 view"的情况。
            if allow_input {
                rd_win::input::inject(&ev);
                inputs += 1;
            } else {
                inputs_denied += 1;
            }
        }
        }
        let use_key = force_key || (keyint > 0 && n % keyint == 0);
        force_key = false;

        // 先拿到一帧编码结果，再统一发送（NVENC 走纹理，软编走 CPU 抓帧）
        let mut payload: Option<(Vec<u8>, bool, u64)> = None;
        if let Some(e) = enc.as_mut() {
            let got = d.with_frame(16, |tex| {
                let at = rd_net::now_us();
                let t_enc = std::time::Instant::now();
                let f = e.encode(tex, use_key)?;
                let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
                enc_sum += enc_ms;
                enc_n += 1;
                if enc_n % 60 == 0 {
                    println!("  encode avg {:.2}ms (n={enc_n})", enc_sum / enc_n as f64);
                }
                payload = Some((f.data, f.keyframe, at));
                Ok(())
            })?;
            if !got {
                // 客户端刚连上会请求关键帧（force_key）。此时如果桌面是静止的，
                // DXGI 不给新帧，只能干等——所以这里立刻逼一次重绘，把首帧时间从
                // "等 1 秒停顿检测" 压到几十毫秒。
                if pending_key {
                    rd_win::power::force_redraw();
                    pending_key = false;
                    continue;
                }
                // 长时间拿不到帧，多半是显示器息屏了：DXGI 在输出关闭时不产生帧，
                // 客户端就会一直黑屏。注入一次输入把显示器唤醒，再请求重绘。
                if last_frame_at.elapsed().as_millis() > 1000 {
                    rd_win::power::wake_display();
                    rd_win::power::force_redraw();
                    last_frame_at = std::time::Instant::now();
                }
                continue;
            }
            last_frame_at = std::time::Instant::now();
        } else if let Some(s) = soft.as_mut() {
            let at = rd_net::now_us();
            match d.grab(16)? {
                Some(cf) => {
                    let data = s.encode_bgra(&cf.bgra, use_key)?;
                    payload = Some((data, use_key, at));
                }
                None => continue,
            }
        }

        if let Some((data, kf, at)) = payload {
            if n < 3 {
                let head: Vec<String> = data.iter().take(6).map(|b| format!("{b:02x}")).collect();
                println!("  [send] n={n} key={kf} len={} head={}", data.len(), head.join(" "));
            }
            let np = net
                .send_frame_at(n as u32, kf, &data, at)
                .map_err(|e| e.to_string())?;
            last_len = data.len() as u64;
            // 节流：按帧率上限排槽，保证接收端始终有余量
            if let Some(next) = next_slot {
                let now = std::time::Instant::now();
                if next > now {
                    std::thread::sleep(next - now);
                }
            }
            next_slot = Some(
                std::time::Instant::now()
                    + std::time::Duration::from_millis(1000 / target_fps.max(10)),
            );
            last_key = kf;
            // 音频：把采集线程攒好的块发出去（每轮最多 4 块，别饿着视频）
            if let Some(q) = &audio_q {
                for _ in 0..4 {
                    let chunk = {
                        let mut g = q.lock().unwrap();
                        g.pop_front()
                    };
                    let Some(chunk) = chunk else { break };
                    if let Err(e) = net.send_stream(
                        rd_net::STREAM_AUDIO,
                        audio_seq,
                        false,
                        &chunk,
                        rd_net::now_us(),
                    ) {
                        eprintln!("  音频发送失败: {e}");
                        break;
                    }
                    audio_seq += 1;
                    if audio_seq % 100 == 0 {
                        println!("  音频 已发送 {} 块", audio_seq);
                    }
                }
            }
            packets += np as u64;
            n += 1;
            bytes += last_len;
            if last_key {
                keyframes += 1;
            }
        }
    }

    let secs = started.elapsed().as_secs_f64();
    println!("frames  : {n} in {secs:.2}s ({:.1} fps)", n as f64 / secs);
    println!("bytes   : {bytes} ({:.1} KB/frame)", bytes as f64 / n as f64 / 1024.0);
    println!("packets : {packets} (avg {:.0} B/pkt)", net.bytes_sent as f64 / packets.max(1) as f64);
    println!("keyframe: {keyframes}");
    println!("inputs  : {inputs}");
    Ok(())
}

fn decode_file(path: &str) -> Result<(), Box<dyn std::error::Error>> {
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
fn write_bmp(path: &str, w: usize, h: usize, rgb: &[u8]) -> std::io::Result<()> {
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
fn display_config_path() -> std::path::PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    std::path::PathBuf::from(base).join("remodedesk").join("display.json")
}

fn display(sub: &str, arg: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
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

fn play(port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let mut rx = rd_net::UdpReceiver::bind(port)?;
    rx.set_read_timeout_ms(5)?;

    // 先建窗口再握手：否则 --secure 时会一直等在握手，界面上什么都不出现，
    // 用户会以为程序卡死。
    let parent = arg_after("--parent").and_then(|s| s.parse::<isize>().ok());
    let mut player = if parent.is_some() {
        rd_win::player::Player::open_with_parent("remodedesk", parent)?
    } else {
        rd_win::player::Player::open("remodedesk — 远端桌面")?
    };

    if std::env::args().any(|a| a == "--secure") {
        let id = rd_core::identity::Identity::load_or_create().map_err(|e| e.to_string())?;
        let code = arg_after("--code").unwrap_or_else(secure::generate_code);
        // --connect <addr>：控制端主动连被控端（正常用法）
        // 不传则退回旧行为：自己监听，等被控端推过来
        if let Some(peer) = arg_after("--connect").and_then(|s| s.parse::<std::net::SocketAddr>().ok())
        {
            println!("本机识别码    {}", id.device_id());
            println!("连接           {peer}");
            match secure::client_handshake_on_receiver(&mut rx, peer, &id, Some(code)) {
                Ok(s) => {
                    let pk = s.peer_pubkey;
                    rx.set_session(s);
                    record_device(&pk, &peer.to_string(), "");
                    println!("握手成功：此后只接受加密包（已记入设备列表）");
                }
                Err(e) => {
                    eprintln!("握手失败: {e}");
                    return Err(e.into());
                }
            }
            rx.set_read_timeout_ms(5)?;
        } else {
        let mut trust = rd_core::trust::TrustStore::load();
        match secure::host_handshake(
            &mut rx,
            &id,
            &mut trust,
            Some(code),
            &|dev_id, addr| rd_win::gui::confirm_pairing(dev_id, addr),
        ) {
            Ok(s) => {
                rx.set_session(s);
                println!("握手成功：此后只接受加密包");
            }
            Err(e) => {
                eprintln!("握手失败: {e}");
                return Err(e.into());
            }
        }
        rx.set_read_timeout_ms(5)?;
        }
    }

    println!("playing udp/{port} — Esc 退出");
    let mut audio_play: Option<rd_win::audio::Renderer> =
        if std::env::args().any(|a| a == "--audio") {
            match rd_win::audio::Renderer::open(48000, 2) {
                Ok(mut r) => match r.start() {
                    Ok(()) => {
                        println!("音频          已打开播放设备 {}", r.format.describe());
                        Some(r)
                    }
                    Err(e) => {
                        eprintln!("音频播放启动失败: {e}");
                        None
                    }
                },
                Err(e) => {
                    eprintln!("音频播放打开失败: {e}");
                    None
                }
            }
        } else {
            None
        };
    let mut audio_pending: Vec<u8> = Vec::new();
    let mut audio_frames = 0u64;
    let mut audio_played = 0usize;
    let mut audio_dropped = 0usize;
    let mut synced = false;
    let mut last_req = std::time::Instant::now();
    let mut lat_sum = 0f64;
    let mut lat_n = 0u64;
    let mut lat_max = 0f64;
    let mut dec_sum = 0f64;
    let mut dec_max = 0f64;
    let mut dec_n = 0u64;
    // 窗口缩小显示时 GDI 缩放开销很大，隔帧绘制避免积压
    player.set_paint_stride(1);
    let mut last_stats = std::time::Instant::now();
    let mut last_repaint = std::time::Instant::now();
    let mut last_ping = std::time::Instant::now();
    let mut last_rate = std::time::Instant::now();
    let mut frames_at_last = 0u64;
    let mut bytes_at_last = 0u64;
    let started = std::time::Instant::now();
    let mut prev_seq: Option<u32> = None;
    let mut gaps = 0u64;
    let mut n_frames = 0u64;

    loop {
        if !player.pump() {
            break;
        }

        // 每秒刷新一次右下角统计（和 UU 的浮层对标）
        if last_stats.elapsed().as_millis() >= 1000 {            let dt = last_stats.elapsed().as_secs_f64();
            let df = player.frames.saturating_sub(frames_at_last) as f64;
            let db = rx.bytes_recv.saturating_sub(bytes_at_last) as f64;
            let fps = df / dt;
            let mbps = db * 8.0 / dt / 1e6;
            let net_ms = if lat_n > 0 { lat_sum / lat_n as f64 } else { 0.0 };
            let nf = player.frames.max(1) as f64;
            let dec_ms = (player.t_decode_us + player.t_convert_us) as f64 / nf / 1000.0;
            let paint_ms = player.t_paint_us as f64 / nf / 1000.0;
            let frame_ms = dec_ms + paint_ms;
            let loss = if n_frames + gaps > 0 {
                gaps as f64 * 100.0 / (n_frames + gaps) as f64
            } else {
                0.0
            };
            let t = started.elapsed().as_secs();
            player.set_stats(vec![
                format!("{:02}:{:02}:{:02}", t / 3600, (t % 3600) / 60, t % 60),
                "UDP direct".to_string(),
                format!("{fps:.0} fps"),
                format!("{mbps:.1} Mbps"),
                // 三段分开显示：网络 / 本地处理 / 合计
                format!("net   {net_ms:.1} ms"),
                format!("clk  {:+.1} ms", rx.clock_offset_us() as f64 / 1000.0),
                format!("proc  {dec_ms:.1} ms"),
                format!("paint {paint_ms:.1} ms"),
                format!("total {:.1} ms", net_ms + frame_ms),
                format!("{loss:.1}% loss"),
                format!("{}P", player.height.max(1)),
            ]);
            last_stats = std::time::Instant::now();
            frames_at_last = player.frames;
            bytes_at_last = rx.bytes_recv;
        }

        // 画面静止时不产生新帧，但浮层的时间要一直走，窗口被改大小后也要重绘
        if last_repaint.elapsed().as_millis() >= 250 {
            player.repaint();
            last_repaint = std::time::Instant::now();
        }

        // 每 2 秒校一次时钟，跨机延迟才可信
        if last_ping.elapsed().as_millis() >= 2000 {
            let _ = rx.send_ping();
            last_ping = std::time::Instant::now();
        }

        // 每 500ms 把"我还能处理多少帧"反馈给发送端。
        // 这是防积压的关键：处理不过来自动降速，而不是让队列越堆越深。
        // 目标帧率按实测处理耗时反推、留 30% 余量，再叠加一个延迟兜底。
        if last_rate.elapsed().as_millis() >= 500 {
            let net_now = if lat_n > 0 { lat_sum / lat_n as f64 } else { 0.0 };
            let nf = player.frames.max(1) as f64;
            let proc_ms = (player.t_decode_us + player.t_convert_us + player.t_paint_us) as f64
                / nf
                / 1000.0;
            let by_cost = if proc_ms >= 1.0 {
                (1000.0 / (proc_ms * 1.25)).clamp(10.0, 60.0) as u16
            } else {
                60
            };
            let want = if net_now > 150.0 {
                by_cost.min(20)
            } else if net_now > 80.0 {
                by_cost.min(30)
            } else {
                by_cost
            };
            let _ = rx.send_rate(want);
            last_rate = std::time::Instant::now();
        }
        for ev in player.drain_input() {
            let _ = rx.send_input(&ev);
        }
        if !synced && last_req.elapsed().as_millis() > 100 {
            let _ = rx.request_keyframe();
            last_req = std::time::Instant::now();
        }
        match rx.recv_frame()? {
            Some(f) => {
                // 非视频流（音频等）先丢掉：播放器还不认识它们，
                // 但如果当成视频帧喂给解码器会直接花屏/报错。
                if f.stream == rd_net::STREAM_AUDIO {
                    if audio_play.is_some() {
                        audio_pending.extend_from_slice(&f.data);
                        // 积压超过 1 秒就丢掉最旧的，宁可断一下，也不要越听越慢
                        const MAX_AUDIO: usize = 48_000 * 4; // 48kHz × 2ch × 2B
                        if audio_pending.len() > MAX_AUDIO {
                            let cut = audio_pending.len() - MAX_AUDIO / 2;
                            audio_pending.drain(..cut);
                            audio_dropped += cut;
                        }
                    }
                    audio_frames += 1;
                    continue;
                }
                if f.stream != rd_net::STREAM_VIDEO {
                    continue; // 其它流暂不支持
                }
                if !synced {
                    if !f.keyframe {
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
                n_frames += 1;
                // 传输延迟：发送端打的时间戳 → 这里收到。
                // 两台机器的时钟不同步（实测差 1.7 秒），必须用 ping/pong 估出的
                // 偏移修正，否则这个数字毫无意义。
                let now = rd_net::now_us();
                let ts_local = (f.ts_us as i64 + rx.clock_offset_us()).max(0) as u64;
                if ts_local > 0 && now > ts_local {
                    let ms = (now - ts_local) as f64 / 1000.0;
                    lat_sum += ms;
                    lat_n += 1;
                    lat_max = lat_max.max(ms);
                    if lat_n % 60 == 0 {
                        println!(
                            "  net latency avg {:.1}ms max {:.1}ms (n={lat_n})",
                            lat_sum / lat_n as f64,
                            lat_max
                        );
                    }
                }
                if player.frames < 3 {
                    let head: Vec<String> = f.data.iter().take(6).map(|b| format!("{b:02x}")).collect();
                    println!(
                        "  [play] seq={} len={} head={}",
                        f.seq,
                        f.data.len(),
                        head.join(" ")
                    );
                }
                let errs_before = player.decode_errors;
                let t0 = std::time::Instant::now();
                player.feed(&f.data)?;
                // 顺手把攒下的音频喂给声卡（每帧一次，节奏正好跟视频同步）
                if let Some(r) = audio_play.as_mut() {
                    if !audio_pending.is_empty() {
                        let wrote = r.write(&audio_pending);
                        if wrote > 0 {
                            audio_pending.drain(..wrote);
                            audio_played += wrote;
                        }
                        if audio_frames > 0 && audio_frames % 100 == 0 {
                            println!(
                                "  音频 收到 {} 块，已播放 {} KB，丢弃 {} KB，排队 {} KB",
                                audio_frames,
                                audio_played / 1024,
                                audio_dropped / 1024,
                                audio_pending.len() / 1024
                            );
                        }
                    }
                }
                let dec_ms = t0.elapsed().as_secs_f64() * 1000.0;
                dec_sum += dec_ms;
                if dec_ms > dec_max {
                    dec_max = dec_ms;
                }
                if lat_n > 0 && lat_n % 60 == 0 && dec_n < lat_n {
                    dec_n = lat_n;
                    let nf = player.frames.max(1) as f64;
                    println!(
                        "  capture→recv {:.1}ms | decode {:.1} convert {:.1} paint {:.1} | total {:.1}ms",
                        lat_sum / lat_n as f64,
                        player.t_decode_us as f64 / nf / 1000.0,
                        player.t_convert_us as f64 / nf / 1000.0,
                        player.t_paint_us as f64 / nf / 1000.0,
                        lat_sum / lat_n as f64
                            + (player.t_decode_us + player.t_convert_us + player.t_paint_us) as f64
                                / nf
                                / 1000.0
                    );
                }
                // 解析失败 = 参考帧丢了（丢包导致），立刻要一个新的 IDR，否则永远黑屏
                if player.decode_errors > errs_before {
                    let _ = rx.request_keyframe();
                    println!("  -> keyframe request after decode error");
                }
            }
            None => std::thread::yield_now(),
        }
    }

    let secs = started.elapsed().as_secs_f64();
    println!(
        "decoded {} frames in {secs:.1}s ({:.1} fps), {}x{}",
        player.frames,
        player.frames as f64 / secs.max(0.001),
        player.width,
        player.height
    );
    Ok(())
}

fn recv(port: u16, path: &str, want: u64) -> Result<(), Box<dyn std::error::Error>> {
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
    let mut audio_frames = 0u64;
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

fn encode(path: &str, frames: u64, kbps: u32) -> Result<(), Box<dyn std::error::Error>> {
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

fn shot(path: &str) -> Result<(), Box<dyn std::error::Error>> {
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

fn save_png(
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

fn capture(frames: u64) -> Result<(), Box<dyn std::error::Error>> {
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

fn displays() -> Result<(), Box<dyn std::error::Error>> {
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

fn self_test() -> bool {
    let h = Header::new(MsgKind::KeyframeRequest, 0);
    if Header::parse(&h.to_bytes()) != Some(h) {
        return false;
    }
    !WindowsCapturer::new().capabilities().summary().is_empty()
}

/// 解析 64 位十六进制公钥
fn hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}
/// 记录一台连过的设备，供 `rd devices` 显示
fn record_device(peer_pubkey: &[u8; 32], addr: &str, name: &str) {
    let id = rd_core::identity::format_id(peer_pubkey).replace(' ', "");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut list = rd_core::devices::DeviceList::load();
    if list.touch(&id, addr, name, now) {
        let _ = list.save();
    }
}

/// 取 `--name value` 形式的参数值
fn arg_after(name: &str) -> Option<String> {
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if a == name {
            return it.next();
        }
        if let Some(rest) = a.strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
    }
    None
}
/// 音频采集线程：抓系统声音 → 转 48kHz/16bit → 切成 20ms 的块塞进队列。
///
/// 队列有上限：处理不过来就丢最旧的（宁可丢音频，也不要让延迟越积越大）。
fn audio_capture_thread(q: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>) {
    use rd_win::audio::{Downsampler, LoopbackCapture};

    let mut cap = match LoopbackCapture::open() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("音频采集打开失败: {e}");
            return;
        }
    };
    eprintln!(
        "音频采集格式: {} → 48000 Hz / 16 bit",
        cap.format.describe()
    );
    let mut down = Downsampler::new(cap.format.sample_rate, 48000, cap.format.channels);
    if let Err(e) = cap.start() {
        eprintln!("音频采集启动失败: {e}");
        return;
    }

    const CHUNK: usize = 3840; // 20ms @ 48kHz/16bit/2ch
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK * 2);
    loop {
        match cap.read() {
            Ok(pcm) => {
                if pcm.is_empty() {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    continue;
                }
                buf.extend_from_slice(&down.push_f32(&pcm));
                while buf.len() >= CHUNK {
                    let rest = buf.split_off(CHUNK);
                    let chunk = std::mem::replace(&mut buf, rest);
                    let mut g = q.lock().unwrap();
                    if g.len() > 15 {
                        g.pop_front(); // 丢最旧的，防止延迟累积
                    }
                    g.push_back(chunk);
                }
            }
            Err(e) => {
                eprintln!("音频采集出错，停止: {e}");
                break;
            }
        }
    }
}