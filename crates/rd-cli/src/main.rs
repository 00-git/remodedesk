//! `rd`：命令行入口。命令实现在 `commands` 子模块里，这里只做分发。

mod punch;
mod secure;
mod identity_store;
mod commands;

use commands::{access_cmd, capture, decode_file, display, displays, encode, play, recv, self_test, send, shot};

use rd_core::proto::VERSION;
use rd_core::traits::Capturer;
use rd_win::WindowsCapturer;

fn main() -> std::process::ExitCode {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "probe".to_string());

    // 没有子命令 = 双击启动，直接进界面。用户不该为了开窗口先学命令行。
    if std::env::args().count() <= 1 {
        // 用 CLI 的 DPAPI 身份存储，别绕开它（否则界面显示「未知」而命令行正常）
        let id = match identity_store::load_or_create() {
            Ok(i) => i.device_id(),
            Err(e) => {
                eprintln!("读取身份失败: {e}");
                "未知".to_string()
            }
        };
        let list = rd_core::devices::DeviceList::load();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // 在线状态：最近 5 分钟连过就算在线（心跳接上之前先用这个近似）
        let devices: Vec<rd_ui::DeviceItem> = list
            .recent()
            .iter()
            .map(|e| rd_ui::DeviceItem {
                id: e.id.clone(),
                addr: e.addr.clone(),
                name: if e.name.is_empty() || e.name == "未命名设备" {
                    e.id.clone()
                } else {
                    e.name.clone()
                },
                online: now.saturating_sub(e.last_seen) < 300,
            })
            .collect();
        let exe = std::env::current_exe().unwrap_or_else(|_| "rd".into());
        let exe2 = exe.clone();
        let exe3 = exe.clone();
        // 远程协助页要读 access.json 的开关与临时码（#33）
        let mut access_cfg = rd_core::access::AccessConfig::load();
        if access_cfg.allow_assist && access_cfg.temp_code.is_none() {
            if access_cfg.rotate_temp().is_ok() {
                let _ = access_cfg.save();
            }
        }
        let assist = rd_ui::AssistState {
            allow_assist: access_cfg.allow_assist,
            temp_code: access_cfg.temp_code.clone().unwrap_or_default(),
            fixed_mode: matches!(access_cfg.code_mode, rd_core::access::CodeMode::Fixed),
        };
        let ui_settings = rd_core::settings::Settings::load();
        let settings_state = rd_ui::SettingsState {
            autostart: ui_settings.autostart,
            prevent_sleep: ui_settings.prevent_sleep,
            keep_awake_while_controlled: ui_settings.keep_awake_while_controlled,
            minimize_to_tray: ui_settings.minimize_to_tray,
            send_system_keys: ui_settings.send_system_keys,
            punch_enabled: ui_settings.punch_enabled,
            listen_port: ui_settings.listen_port,
            allow_control: access_cfg.allow_control,
            allow_assist: access_cfg.allow_assist,
        };
        // 启动时把「防止休眠」按上次的设置生效
        if ui_settings.prevent_sleep {
            let _ = rd_win::system_settings::prevent_sleep(true);
        }
        let cb = rd_ui::UiCallbacks {
            on_connect_device: Box::new(move |addr: String, code: String| {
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
                // 视频嵌进界面窗口（#30 阶段 0）：找不到就退回独立窗口
                if let Some(hwnd) = rd_win::gui::find_own_window() {
                    args.push("--parent".to_string());
                    args.push(hwnd.to_string());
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
            // 自绘标题栏：窗口控制都落到本进程的顶层窗口上
            on_minimize: Box::new(|| {
                if let Some(hwnd) = rd_win::gui::find_own_window() {
                    rd_win::gui::minimize_window(hwnd);
                }
            }),
            on_maximize: Box::new(|| {
                if let Some(hwnd) = rd_win::gui::find_own_window() {
                    rd_win::gui::toggle_maximize(hwnd);
                }
            }),
            on_close: Box::new(|| {
                if let Some(hwnd) = rd_win::gui::find_own_window() {
                    rd_win::gui::close_window(hwnd);
                }
                std::process::exit(0);
            }),
            on_drag: Box::new(|| {
                if let Some(hwnd) = rd_win::gui::find_own_window() {
                    rd_win::gui::drag_window(hwnd);
                }
            }),
            on_toolbar: Box::new(|_label: String| {}),
            on_setting_toggled: Box::new(|key: String, on: bool| -> bool {
                match key.as_str() {
                    // 安全页的两个开关是授权配置，改 access.json
                    "allow_control" | "allow_assist" => {
                        let mut cfg = rd_core::access::AccessConfig::load();
                        if key == "allow_control" {
                            cfg.allow_control = on;
                        } else {
                            cfg.allow_assist = on;
                            if on && cfg.temp_code.is_none() && cfg.rotate_temp().is_err() {
                                eprintln!("生成临时验证码失败");
                                return false;
                            }
                        }
                        if let Err(e) = cfg.save() {
                            eprintln!("保存授权配置失败: {e}");
                            return false;
                        }
                        true
                    }
                    _ => {
                        // 先做系统层面的动作，成功了才落盘（避免界面显示"已开启"但注册表没写进去）
                        if key == "autostart" {
                            if let Err(e) = rd_win::system_settings::set_autostart(on) {
                                eprintln!("设置开机自启失败: {e}");
                                return false;
                            }
                        }
                        if key == "prevent_sleep" {
                            if let Err(e) = rd_win::system_settings::prevent_sleep(on) {
                                eprintln!("设置休眠状态失败: {e}");
                                return false;
                            }
                        }
                        let mut s = rd_core::settings::Settings::load();
                        if !s.set_flag(&key, on) {
                            eprintln!("未知设置项: {key}");
                            return false;
                        }
                        if let Err(e) = s.save() {
                            eprintln!("保存设置失败: {e}");
                            return false;
                        }
                        true
                    }
                }
            }),
            on_listen_port_saved: Box::new(|port: String| {
                if let Ok(p) = port.parse::<u16>() {
                    if p >= 1024 {
                        let mut s = rd_core::settings::Settings::load();
                        s.listen_port = p;
                        if let Err(e) = s.save() {
                            eprintln!("保存监听端口失败: {e}");
                        }
                    }
                }
            }),
            on_toggle_assist: Box::new(|on: bool| {
                let mut cfg = rd_core::access::AccessConfig::load();
                cfg.allow_assist = on;
                if on && cfg.temp_code.is_none() && cfg.rotate_temp().is_err() {
                    eprintln!("生成临时验证码失败");
                }
                if let Err(e) = cfg.save() {
                    eprintln!("保存协助开关失败: {e}");
                }
            }),
            on_cycle_code_mode: Box::new(|| {
                let mut cfg = rd_core::access::AccessConfig::load();
                cfg.code_mode = match cfg.code_mode {
                    rd_core::access::CodeMode::Temp => rd_core::access::CodeMode::Fixed,
                    rd_core::access::CodeMode::Fixed => rd_core::access::CodeMode::Temp,
                };
                let _ = cfg.save();
                matches!(cfg.code_mode, rd_core::access::CodeMode::Fixed)
            }),
            on_copy_share: Box::new(|text: String| rd_win::clipboard::set_text(&text)),
            on_rotate_code: Box::new(|| {
                let mut cfg = rd_core::access::AccessConfig::load();
                let code = cfg.rotate_temp().unwrap_or_default();
                let _ = cfg.save();
                code
            }),
            on_connect_partner: Box::new(move |id: String, code: String| {
                let mut args = vec![
                    "connect".to_string(),
                    id,
                    "--secure".to_string(),
                    "--audio".to_string(),
                ];
                if !code.trim().is_empty() {
                    args.push("--code".to_string());
                    args.push(code);
                }
                if let Some(hwnd) = rd_win::gui::find_own_window() {
                    args.push("--parent".to_string());
                    args.push(hwnd.to_string());
                }
                let _ = std::process::Command::new(&exe3).args(&args).spawn();
            }),
        };
        return match rd_ui::run(id, devices, assist, settings_state, cb) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("界面启动失败: {e}");
                std::process::ExitCode::from(1)
            }
        };
    }

    // UAC 提权实例：只回答"我是不是管理员"，不碰任何业务文件（#40）
    if arg == "--elevate-confirm-admin" {
        let nonce = std::env::args().nth(2).unwrap_or_default();
        let ok = validate_nonce(&nonce) && rd_win::elevate::is_elevated();
        return std::process::ExitCode::from(if ok { 0 } else { 2 });
    }

    // 未确认的高危安全事件：任何命令启动都提示（events 本身除外）
    if arg != "access" {
        access_cmd::warn_unread();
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
        "netdiag" => {
            // 诊断：公网映射 / NAT 行为 / CGNAT / IPv6 出站
            let r = rd_net::netdiag::diag();
            if std::env::args().any(|a| a == "--json") {
                println!("{}", rd_net::netdiag::to_json(&r));
            } else {
                print!("{}", rd_net::netdiag::render(&r));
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
            if let Some(warn) = punch::nat_precheck(&sock, public) {
                println!();
                println!("警告：{warn}");
            }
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
            match identity_store::load_or_create() {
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
        "resolve" => {
            // 从 MQTT 拉一次公告（#15 的解析侧，调试与自动化都可用）
            let Some(code) = std::env::args().nth(2) else {
                eprintln!("用法: rd resolve <九位识别码>");
                return std::process::ExitCode::from(1);
            };
            let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() != 9 {
                eprintln!("识别码必须是九位");
                return std::process::ExitCode::from(1);
            }
            if rd_net::signaling::enabled() {
                if let Ok(addr) =
                    rd_net::signaling::lookup(&digits, std::time::Duration::from_millis(1500))
                {
                    println!("{addr}");
                    return std::process::ExitCode::SUCCESS;
                }
            }
            if std::env::var(rd_net::dht::DISABLE_ENV).is_err() {
                eprintln!("信令里没有，正在查公共 DHT（可能要几秒）…");
                if let Ok(addr) = rd_net::dht::query(&digits, 900) {
                    println!("{addr}");
                    return std::process::ExitCode::SUCCESS;
                }
            }
            match rd_net::mqtt::resolve(&digits, std::time::Duration::from_secs(8)) {
                Ok(addr) => println!("{addr}"),
                Err(e) => {
                    if rd_net::signaling::enabled() {
                        eprintln!("解析失败：信令里没有这条公告，MQTT 也失败（{e}）");
                    } else {
                        eprintln!(
                            "解析失败: {e}（信令未配置：设置 {} 可自建）",
                            rd_net::signaling::URLS_ENV
                        );
                    }
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "announce" => {
            // 把「码 → 地址」发布到 MQTT retained 主题（#15）
            let Some(addr) = std::env::args().nth(2) else {
                eprintln!("用法: rd announce <地址:端口>（broker 用 RD_MQTT_BROKER 或默认公共 broker）");
                return std::process::ExitCode::from(1);
            };
            if addr.parse::<std::net::SocketAddr>().is_err() {
                eprintln!("地址不合法：{addr}");
                return std::process::ExitCode::from(1);
            }
            match identity_store::load_or_create() {
                Ok(id) => {
                    let code = id.device_id_digits();
                    let mut any = false;
                    if rd_net::signaling::enabled() {
                        match rd_net::signaling::announce(&code, &addr) {
                            Ok(url) => {
                                println!("已公告到信令：{code} → {addr}（{url}）");
                                any = true;
                            }
                            Err(e) => eprintln!("信令公告失败: {e}"),
                        }
                    }
                    if std::env::var(rd_net::mqtt::BROKER_ENV).is_ok() {
                        match rd_net::mqtt::announce(&code, &addr) {
                            Ok(()) => {
                                println!(
                                    "已公告到 MQTT：{code} → {addr}（broker {}）",
                                    rd_net::mqtt::broker()
                                );
                                any = true;
                            }
                            Err(e) => eprintln!("MQTT 公告失败: {e}"),
                        }
                    }
                    if std::env::var(rd_net::dht::DISABLE_ENV).is_err() {
                        match rd_net::dht::announce(&code, &addr) {
                            Ok(n) => {
                                println!("已公告到 DHT：{code} → {addr}（写入 {n} 个节点）");
                                any = true;
                            }
                            Err(e) => eprintln!("DHT 公告失败: {e}"),
                        }
                    }
                    if !any {
                        eprintln!(
                            "没有可用的公告通道：设置 {} 指向你的信令服务，\
                             或设置 {} 用 MQTT（DHT 未响应时也可用 {} 关掉它）",
                            rd_net::signaling::URLS_ENV,
                            rd_net::mqtt::BROKER_ENV,
                            rd_net::dht::DISABLE_ENV
                        );
                        return std::process::ExitCode::from(1);
                    }
                    // 5 分钟刷新一次，设备下线后条目自然过期（#11 的礼貌性约束）
                    if std::env::args().any(|a| a == "--watch") {
                        println!("--watch：每 5 分钟重新公告一次，Ctrl+C 结束");
                        loop {
                            std::thread::sleep(std::time::Duration::from_secs(300));
                            if rd_net::signaling::enabled() {
                                let _ = rd_net::signaling::announce(&code, &addr);
                            }
                            if std::env::var(rd_net::dht::DISABLE_ENV).is_err() {
                                let _ = rd_net::dht::announce(&code, &addr);
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("读取身份失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "autostart" => {
            // 开机自启开关（#34）：写/删 HKCU 的 Run 项，界面里也有同一个开关
            let on = std::env::args().nth(2).map(|s| s == "on").unwrap_or(false);
            match rd_win::system_settings::set_autostart(on) {
                Ok(()) => {
                    println!("开机自启已{}", if on { "开启" } else { "关闭" });
                    std::process::ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("设置失败: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "hwdec-probe" => {
            for line in rd_win::hwdec::probe_decoders() {
                println!("{line}");
            }
            std::process::ExitCode::SUCCESS
        }
        "hwdec-check" => {
            // 硬解自检（#6）：能不能建起 D3D11 设备 + H.264 解码 MFT
            match rd_win::hwdec::self_check() {
                Ok(msg) => {
                    println!("{msg}");
                    std::process::ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("硬解不可用: {e}（会回退 openh264 软解）");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "dht" => {
            // 公共 DHT 自检（#11）：看路由节点能不能连上
            let seeds = rd_net::dht::public_seeds();
            if seeds.is_empty() {
                eprintln!("路由节点域名解析失败（检查 DNS / 网络）");
                return std::process::ExitCode::from(1);
            }
            println!(
                "引导节点：{}",
                seeds
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join("、")
            );
            let answered = rd_net::dht::probe(&seeds, std::time::Duration::from_secs(2));
            println!("路由应答：{answered}/{}", seeds.len());
            if answered == 0 {
                println!("没有任何路由应答：这个网络大概拦了 UDP 6881，DHT 解析不可用");
                return std::process::ExitCode::from(1);
            }
            let nodes = rd_net::dht::lookup(
                rd_core::announce::target_id("000000000"),
                &seeds,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            );
            println!("找到 {} 个候选节点，公共 DHT 可用", nodes.len());
            std::process::ExitCode::SUCCESS
        }
        "signaling" => {
            // 自托管信令自检（#17）：列出配置的地址并逐个探活
            let urls = rd_net::signaling::urls();
            if urls.is_empty() {
                println!(
                    "未配置信令服务。设置 {} 后生效，例如：\n  \
                     RD_SIGNALING_URLS=https://sig.example.com,http://127.0.0.1:9000",
                    rd_net::signaling::URLS_ENV
                );
                return std::process::ExitCode::SUCCESS;
            }
            let mut bad = 0;
            for url in &urls {
                match rd_net::signaling::health(url, std::time::Duration::from_millis(1500)) {
                    Ok((records, _)) => println!("✓ {url}　在线，{records} 条记录"),
                    Err(e) => {
                        bad += 1;
                        println!("✗ {url}　{e}");
                    }
                }
            }
            if bad > 0 {
                return std::process::ExitCode::from(1);
            }
            std::process::ExitCode::SUCCESS
        }
        "usb" => {
            // 可携带身份（#13）：导出/导入加密后的身份种子
            let sub = std::env::args().nth(2).unwrap_or_else(|| "status".into());
            match sub.as_str() {
                "export" => {
                    let Some(path) = std::env::args().nth(3) else {
                        eprintln!("用法: rd usb export <路径，如 E:\\remodedesk.id>");
                        return std::process::ExitCode::from(1);
                    };
                    let id = match identity_store::load_or_create() {
                        Ok(i) => i,
                        Err(e) => {
                            eprintln!("读取身份失败: {e}");
                            return std::process::ExitCode::from(1);
                        }
                    };
                    let Some(p1) = rd_win::console::read_password("U 盘密码（至少 6 位）: ") else {
                        eprintln!("没有输入密码");
                        return std::process::ExitCode::from(1);
                    };
                    let Some(p2) = rd_win::console::read_password("再输一次: ") else {
                        eprintln!("没有输入密码");
                        return std::process::ExitCode::from(1);
                    };
                    if p1 != p2 {
                        eprintln!("两次输入不一致");
                        return std::process::ExitCode::from(1);
                    }
                    match rd_core::portable::encode(&id.seed(), &p1)
                        .and_then(|data| std::fs::write(&path, data).map_err(|e| e.to_string()))
                    {
                        Ok(()) => println!("已导出到 {path}（识别码 {}）", id.device_id()),
                        Err(e) => {
                            eprintln!("导出失败: {e}");
                            return std::process::ExitCode::from(1);
                        }
                    }
                }
                "import" => {
                    let Some(path) = std::env::args().nth(3) else {
                        eprintln!("用法: rd usb import <路径>");
                        return std::process::ExitCode::from(1);
                    };
                    let data = match std::fs::read(&path) {
                        Ok(d) => d,
                        Err(e) => {
                            eprintln!("读取失败: {e}");
                            return std::process::ExitCode::from(1);
                        }
                    };
                    let Some(p) = rd_win::console::read_password("U 盘密码: ") else {
                        eprintln!("没有输入密码");
                        return std::process::ExitCode::from(1);
                    };
                    let seed = match rd_core::portable::decode(&data, &p) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("导入失败: {e}");
                            return std::process::ExitCode::from(1);
                        }
                    };
                    let id = rd_core::identity::Identity::from_seed(&seed);
                    let target = match rd_core::identity::identity_path() {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("找不到身份目录: {e}");
                            return std::process::ExitCode::from(1);
                        }
                    };
                    if let Err(e) = identity_store::save(&id, &target) {
                        eprintln!("写入身份失败: {e}");
                        return std::process::ExitCode::from(1);
                    }
                    println!("已导入，识别码 {}（旧身份如需保留请先备份）", id.device_id());
                }
                other => {
                    eprintln!("未知子命令: {other}（export / import）");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "gamepad" => {
            // 手柄自检（#5）：读 XInput + 尝试建立虚拟手柄
            match rd_win::gamepad::poll() {
                Some(p) => println!("本机手柄：buttons=0x{:04x} LT={} RT={} L=({},{}) R=({},{})", p.buttons, p.lt, p.rt, p.lx, p.ly, p.rx, p.ry),
                None => println!("没有检测到 XInput 手柄（或 xinput1_4.dll 不可用）"),
            }
            match rd_win::gamepad::ensure_vigem() {
                Ok(()) => println!("虚拟手柄：已建立（ViGEmBus）"),
                Err(e) => println!("虚拟手柄：不可用 —— {e}"),
            }
            std::process::ExitCode::SUCCESS
        }
        "group" => {
            use rd_core::group::GroupKey;
            let sub = std::env::args().nth(2).unwrap_or_else(|| "show".into());
            match sub.as_str() {
                "new" => match GroupKey::generate().and_then(|k| k.save().map(|_| k)) {
                    Ok(k) => println!("群组密钥已生成：{}", k.to_hex()),
                    Err(e) => {
                        eprintln!("生成失败: {e}");
                        return std::process::ExitCode::from(1);
                    }
                },
                "show" => match GroupKey::load() {
                    Some(k) => println!("群组密钥：{}", k.to_hex()),
                    None => println!("未设置。rd group new 生成，或 rd group import <64位hex>"),
                },
                "import" => match std::env::args().nth(3) {
                    Some(hex) => match GroupKey::from_hex(&hex).and_then(|k| k.save().map(|_| k)) {
                        Ok(k) => println!("已导入群组密钥：{}", k.to_hex()),
                        Err(e) => {
                            eprintln!("导入失败: {e}");
                            return std::process::ExitCode::from(1);
                        }
                    },
                    None => {
                        eprintln!("用法: rd group import <64位hex>");
                        return std::process::ExitCode::from(1);
                    }
                },
                "sync" => {
                    let Some(key) = GroupKey::load() else {
                        eprintln!("还没有群组密钥（rd group new 或 import）");
                        return std::process::ExitCode::from(1);
                    };
                    let mut list = rd_core::devices::DeviceList::load();
                    let got = rd_net::groupsync::pull(&key, std::time::Duration::from_secs(2));
                    let mut merged = 0;
                    for (from, other) in &got {
                        for e in other.recent() {
                            if list.touch(&e.id, &e.addr, &e.name, e.last_seen) {
                                merged += 1;
                            }
                        }
                        println!("  来自 {from}：{} 台", other.len());
                    }
                    if list.save().is_err() {
                        eprintln!("保存失败");
                        return std::process::ExitCode::from(1);
                    }
                    println!("同步完成，新增 {merged} 台");
                }
                other => {
                    eprintln!("未知子命令: {other}（new / show / import / sync）");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "scan" => {
            // 扫描本网段（#14）：逐主机发「谁在线」，只扫自己的 /24
            let base = match std::env::args().nth(2) {
                Some(s) => match s.parse::<std::net::Ipv4Addr>() {
                    Ok(ip) => ip,
                    Err(_) => {
                        eprintln!("用法: rd scan [本网段地址，如 192.168.1.10]");
                        return std::process::ExitCode::from(1);
                    }
                },
                None => match rd_net::netdiag::local_v4() {
                    Some(ip) => ip,
                    None => {
                        eprintln!("取不到本机 IPv4，请手动指定网段地址");
                        return std::process::ExitCode::from(1);
                    }
                },
            };
            println!("扫描 {} 的 /24（{} 个地址，约 2 秒）", base, 254);
            let found = rd_net::lan::scan(base, rd_net::lan::port(), std::time::Duration::from_secs(2));
            if found.is_empty() {
                println!("（没有发现设备；对端需要 rd send --listen 且允许被控）");
            } else {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut list = rd_core::devices::DeviceList::load();
                for (from, ans) in &found {
                    println!("  {}  {}  {}", ans.code, from, ans.fingerprint);
                    let addr = std::net::SocketAddr::new(from.ip(), ans.port);
                    list.touch(&ans.code, &addr.to_string(), "扫描发现", now);
                }
                let _ = list.save();
                println!("已写入设备列表，可直接 rd connect <识别码>");
            }
            std::process::ExitCode::SUCCESS
        }
        "invite" => {
            let port = std::env::args()
                .nth(2)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(9000);
            match identity_store::load_or_create() {
                Ok(id) => {
                    let ip = rd_net::netdiag::local_v4()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| "127.0.0.1".into());
                    println!("{}@{ip}:{port}", id.device_id_digits());
                }
                Err(e) => {
                    eprintln!("读取身份失败: {e}");
                    return std::process::ExitCode::from(1);
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "join" => {
            // 邀请码：<九位识别码>@<地址>:<端口>
            let Some(code) = std::env::args().nth(2) else {
                eprintln!("用法: rd join <九位识别码>@<地址>:<端口>");
                return std::process::ExitCode::from(1);
            };
            let Some((id, addr)) = code.split_once('@') else {
                eprintln!("邀请码格式不对，应为 <识别码>@<地址>:<端口>");
                return std::process::ExitCode::from(1);
            };
            let digits: String = id.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() != 9 || addr.parse::<std::net::SocketAddr>().is_err() {
                eprintln!("邀请码里的识别码或地址不合法");
                return std::process::ExitCode::from(1);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut list = rd_core::devices::DeviceList::load();
            list.touch(&digits, addr, "邀请导入", now);
            if let Err(e) = list.save() {
                eprintln!("保存失败: {e}");
                return std::process::ExitCode::from(1);
            }
            println!("已加入：{digits} → {addr}（之后可 rd connect {digits}）");
            std::process::ExitCode::SUCCESS
        }
        "init" => {
            match access_cmd::init() {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("初始化失败: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "access" => {
            match access_cmd::run() {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        // 旧命令名保留，只读；授权管理走 rd access
        "trust" => {
            let cfg = rd_core::access::AccessConfig::load();
            let sub = std::env::args().nth(2).unwrap_or_else(|| "list".to_string());
            if sub != "list" {
                eprintln!("rd trust 只保留查看功能；授权管理请用 rd access（如 rd access pair rm <识别码>）");
                return std::process::ExitCode::from(1);
            }
            if let Some(p) = rd_core::access_path() {
                println!("授权文件: {}", p.display());
            }
            if cfg.is_empty() {
                println!("（还没有授权任何设备）");
                println!("首次配对成功后会出现在这里");
            } else {
                println!("{:<13} {:<10} {:<8} {}", "识别码", "权限", "备注", "公钥前 8 位");
                for d in &cfg.paired {
                    let short: String = d.pk.chars().take(8).collect();
                    println!(
                        "{:<13} {:<10} {:<8} {}",
                        d.id,
                        d.permission.as_str(),
                        d.name,
                        short
                    );
                }
            }
            std::process::ExitCode::SUCCESS
        }
        "crypto" => {
            use rd_core::handshake::{ClientHandshake, HelloReply, HostHandshake, HostPolicy};
            use rd_core::identity::Identity;

            println!("=== 握手演示（本机两端，真实密码学运算）===");
            let host_id = Identity::generate().expect("host id");
            let client_id = Identity::generate().expect("client id");
            println!("被控端识别码  {}", host_id.device_id());
            println!("控制端识别码  {}", client_id.device_id());

            let client_pub = client_id.public_key();
            let mut client = ClientHandshake::new(&client_id, None).expect("client");
            let mut host = HostHandshake::new(
                &host_id,
                HostPolicy {
                    allow_control: true,
                    codes: vec![],
                    trusted: vec![rd_core::access::PairedDevice {
                        id: rd_core::identity::format_id(&client_pub).replace(' ', ""),
                        name: "演示设备".into(),
                        pk: client_pub.iter().map(|b| format!("{b:02x}")).collect(),
                        added: 0,
                        permission: rd_core::trust::Permission::Control,
                        assist: false,
                    }],
                },
            );

            let hello = client.hello();
            println!("1. HELLO   {} 字节", hello.len());
            let reply = match host.on_hello(&hello).expect("reply") {
                HelloReply::Challenge(v) => v,
                HelloReply::Reject(_) => {
                    eprintln!("被控端拒绝：总开关已关闭");
                    return std::process::ExitCode::from(1);
                }
            };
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
            let id = match identity_store::load_or_create() {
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
            match play(port, None) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("play failed: {e}");
                    std::process::ExitCode::from(1)
                }
            }
        }
        "connect" => {
            // 只输九位识别码：先校验，再从记忆地址解析出对端，然后走同一条接收路径
            let Some(text) = std::env::args().nth(2) else {
                eprintln!("用法: rd connect <九位识别码>");
                return std::process::ExitCode::from(1);
            };
            let code = match rd_core::codec::Code::parse(&text) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("识别码无效: {e}");
                    return std::process::ExitCode::from(1);
                }
            };
            let devices = rd_core::devices::DeviceList::load();
            let resolved = match rd_net::rendezvous::resolve_verbose(
                code,
                &devices,
                std::time::Duration::from_secs(2),
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("{e}");
                    return std::process::ExitCode::from(1);
                }
            };
            let mut peer = match resolved.addrs.first().copied() {
                Some(a) => a,
                None => {
                    eprintln!("解析不到可用地址");
                    return std::process::ExitCode::from(1);
                }
            };
            // 多个候选时并发竞速，第一个回包的胜出（#42）
            if resolved.addrs.len() > 1 {
                let cands: Vec<rd_net::candidate::Candidate> = resolved
                    .addrs
                    .iter()
                    .map(|a| rd_net::candidate::Candidate::new(*a))
                    .collect();
                let sock = match std::net::UdpSocket::bind(("0.0.0.0", 0)) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("绑定探测端口失败: {e}");
                        return std::process::ExitCode::from(1);
                    }
                };
                match rd_net::candidate::race(
                    &sock,
                    &cands,
                    std::time::Duration::from_secs(2),
                ) {
                    Some(won) => {
                        println!("候选竞速     {} 个候选，{} 胜出（{}ms）", cands.len(), won.addr, won.rtt_ms);
                        peer = won.addr;
                    }
                    None => println!("候选竞速     全部无应答，按解析顺序尝试 {}", peer),
                }
            }
            println!(
                "识别码解析   {code} → {peer}（来源：{}）",
                resolved.source.label()
            );
            match play(0, Some(peer)) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("connect failed: {e}");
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

/// 取 `--name value` 形式的参数值
/// 校验提权实例的 nonce：文件存在且内容一致，用完即删
fn validate_nonce(nonce: &str) -> bool {
    if nonce.is_empty() {
        return false;
    }
    let Some(path) = rd_core::access_path()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .map(|d| d.join("elevate.nonce"))
    else {
        return false;
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    let _ = std::fs::remove_file(&path);
    text.trim() == nonce
}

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
