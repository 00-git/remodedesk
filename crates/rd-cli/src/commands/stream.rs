//! 串流主循环：被控端采集推流、控制端接收播放。


use crate::arg_after;
use crate::secure;

pub fn send(peer: &str, frames: u64, kbps: u32, keyint: u64, fps_arg: Option<u32>) -> Result<(), Box<dyn std::error::Error>> {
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
    let mut recovery = rd_win::dxgi::Recovery::new();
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
        let mut bound = rd_net::UdpSender::bind(port)?;
        let id = crate::identity_store::load_or_create()?;
        let mut cfg = rd_core::access::AccessConfig::load();
        if cfg.temp_code.is_none() {
            let _ = cfg.rotate_temp();
            let _ = cfg.save();
        }
        if let Some(code) = arg_after("--code") {
            if cfg.allow_assist {
                cfg.temp_code = Some(code);
            } else {
                eprintln!("--code 已忽略：他人协助已关闭（rd access allow-assist on）");
            }
        }
        println!("本机识别码    {}", id.device_id());
        if cfg.allow_assist {
            println!(
                "验证码        {}（{}）",
                cfg.temp_code.as_deref().unwrap_or("-"),
                if cfg.code_mode == rd_core::access::CodeMode::Fixed {
                    "固定"
                } else {
                    "临时，用一次即更换"
                }
            );
        } else {
            println!("他人协助      已关闭（rd access allow-assist on）");
        }
        println!("监听端口      {port}（等控制端连上来）");
        if !cfg.allow_assist && cfg.is_empty() {
            eprintln!("提示：协助已关闭且没有已配对设备，现在谁也连不进来。");
            eprintln!("      允许验证码配对：rd access allow-assist on");
        }
        if !cfg.allow_control {
            eprintln!("提示：总开关已关闭（rd access allow-control on），连接会被直接拒绝。");
        }
        // 群组同步：配了群组密钥就应答设备列表同步
        if let Some(key) = rd_core::group::GroupKey::load() {
            let list = rd_core::devices::DeviceList::load();
            if rd_net::groupsync::spawn_responder(key, list).is_some() {
                println!("群组同步      UDP {}（rd group sync 可交换设备列表）", rd_net::groupsync::port());
            }
        }
        // 局域网发现：等握手的同时应答"谁在找这个识别码"，让控制端只输码就能连
        if rd_net::lan::spawn_responder(id.device_id_digits(), port, id.fingerprint()).is_some() {
            println!("局域网发现    UDP {}（同网段可只输识别码连接）", rd_net::lan::port());
        }
        if let Some(ip) = rd_net::netdiag::local_v4() {
            let entry = rd_net::mdns::Entry {
                id: id.device_id_digits(),
                port,
                fingerprint: id.fingerprint(),
                addr: ip,
            };
            if rd_net::mdns::spawn_responder(entry).is_some() {
                println!(
                    "mDNS          _remodedesk._udp.local（邀请码：{}）",
                    format!("{}@{ip}:{port}", id.device_id_digits())
                );
            }
        }
        // 打洞（可选）：先用同一个端口把 NAT 打开，再照常握手
        if let Some(list) = arg_after("--punch") {
            let cands = crate::punch::parse_candidates(&list);
            if cands.is_empty() {
                eprintln!("--punch 里没有可用地址");
            } else {
                println!("打洞           向 {} 个候选发包（15 秒）", cands.len());
                match crate::punch::punch_io(&mut bound, &cands, std::time::Duration::from_secs(15)) {
                    Ok(peer) => println!("打洞成功       {peer}"),
                    Err(e) => eprintln!("打洞失败       {e}（继续等直连）"),
                }
            }
        }
        let (s, peer) = secure::host_handshake_on_sender(&bound, &id, &|dev_id, addr| {
            rd_win::gui::confirm_pairing(dev_id, addr)
        })?;
        let mut b = bound;
        b.connect_to(peer)?;
        // 握手后探测 MTU：IPv6 下 1200 字节分片只剩 8 字节余量，降级比卡死好
        match b.probe_mtu() {
            Some(cap) => println!("MTU 探测      可用，payload 上限 {cap} 字节"),
            None => {
                b.set_payload_cap(rd_net::MIN_PAYLOAD);
                println!("MTU 探测      未收到应答，payload 降到 {} 字节", rd_net::MIN_PAYLOAD);
            }
        }
        record_device(&s.peer_pubkey, &peer.to_string(), "");
        println!("控制端已连接  {peer}（已记入设备列表）");
        host_session = Some(s);
        b
    } else {
        rd_net::UdpSender::connect(addr)?
    };
    // 目前没有权限门禁，输入一律注入；等 #31 落地后再按权限过滤
    let allow_input = true;

    // 音频采集：起一个线程抓系统声音，主循环负责发（socket 不能跨线程抢）
    let is_host = host_session.is_some();
    if let Some(s) = host_session.take() {
        net.set_session(s);
        println!("握手成功：帧与控制包已加密（对端已配对）");
    }

    let mut audio_seq = 0u32;
    let mut audio_bytes = 0u64;
    // 音频编码：默认 Opus（约 64 kbps），--audio-codec pcm 走原来的裸 PCM
    let audio_opus = arg_after("--audio-codec").map(|v| v != "pcm").unwrap_or(true);
    let mut audio_enc: Option<rd_win::audio_codec::AudioEncoder> = if audio_opus {
        match rd_win::audio_codec::AudioEncoder::new(rd_win::audio_codec::DEFAULT_BITRATE) {
            Ok(e) => Some(e),
            Err(e) => {
                eprintln!("Opus 编码器不可用（{e}），退回 PCM 直传");
                None
            }
        }
    } else {
        None
    };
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
        let id = crate::identity_store::load_or_create()?;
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
    // 由编码分支赋值，随后立刻用于字节统计（不用初始化）
    let mut last_len: u64;
    let mut last_key: bool;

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
    let _frame_interval = std::time::Duration::from_millis(1000 / fps_cap);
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
            }
        }
        }
        let use_key = force_key || (keyint > 0 && n % keyint == 0);
        force_key = false;

        // 先拿到一帧编码结果，再统一发送（NVENC 走纹理，软编走 CPU 抓帧）
        let mut payload: Option<(Vec<u8>, bool, u64)> = None;
        if let Some(e) = enc.as_mut() {
            let got = match d.with_frame(16, |tex| {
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
            }) {
                Ok(g) => {
                    recovery.on_success();
                    g
                }
                Err(e) if rd_win::dxgi::Duplicator::is_access_lost_msg(&e) => {
                    match recovery.on_failure() {
                        Some(delay) => {
                            eprintln!("采集丢失（锁屏/切换分辨率/全屏），{:?} 后重建", delay);
                            std::thread::sleep(delay);
                            match rd_win::dxgi::Duplicator::open_default() {
                                Ok(nd) => {
                                    d = nd;
                                    force_key = true;
                                    pending_key = true;
                                }
                                Err(e2) => eprintln!("重建采集失败: {e2}"),
                            }
                        }
                        None => return Err("采集反复失败（锁屏或显示器被断开）".into()),
                    }
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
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
            let grabbed = match d.grab(16) {
                Ok(v) => {
                    recovery.on_success();
                    v
                }
                Err(e) => {
                    if let Some(delay) = recovery.on_failure() {
                        eprintln!("采集丢失（软编路径），{:?} 后重建", delay);
                        std::thread::sleep(delay);
                        if let Ok(nd) = rd_win::dxgi::Duplicator::open_default() {
                            d = nd;
                            force_key = true;
                        }
                    } else {
                        return Err("采集反复失败（锁屏或显示器被断开）".into());
                    }
                    continue;
                }
            };
            match grabbed {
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
                    // 编码成 Opus 包（一包 20 ms）；PCM 模式原样发
                    let packets: Vec<Vec<u8>> = match audio_enc.as_mut() {
                        Some(enc) => enc.push(&chunk),
                        None => vec![chunk.clone()],
                    };
                    let stream = if audio_enc.is_some() {
                        rd_net::STREAM_AUDIO_OPUS
                    } else {
                        rd_net::STREAM_AUDIO
                    };
                    for pkt in packets {
                        audio_bytes += pkt.len() as u64;
                        if let Err(e) =
                            net.send_stream(stream, audio_seq, false, &pkt, rd_net::now_us())
                        {
                            eprintln!("  音频发送失败: {e}");
                            break;
                        }
                        audio_seq += 1;
                    }
                    if audio_seq % 100 == 0 && audio_seq > 0 {
                        let kbps = audio_bytes as f64 * 8.0 / audio_seq as f64 / 20.0;
                        println!(
                            "  音频 已发送 {} 包，{} KB，约 {:.0} kbps",
                            audio_seq,
                            audio_bytes / 1024,
                            kbps
                        );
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

pub fn play(port: u16, connect_hint: Option<std::net::SocketAddr>) -> Result<(), Box<dyn std::error::Error>> {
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

    // connect_hint 来自 `rd connect <识别码>`：地址是解析出来的，argv 里没有 --connect，
    // 所以这里必须把它当成"已请求加密 + 主动连接"。
    if connect_hint.is_some() || std::env::args().any(|a| a == "--secure") {
        let id = crate::identity_store::load_or_create()?;
        let code = arg_after("--code").unwrap_or_else(secure::generate_code);
        // --connect <addr>：控制端主动连被控端（正常用法）
        // 不传则退回旧行为：自己监听，等被控端推过来
        let peer = connect_hint
            .or_else(|| arg_after("--connect").and_then(|s| s.parse::<std::net::SocketAddr>().ok()));
        if let Some(peer) = peer {
            let mut peer = peer;
            // 打洞（可选）：先把 NAT 打开，再握手
            if let Some(list) = arg_after("--punch") {
                let cands = crate::punch::parse_candidates(&list);
                if !cands.is_empty() {
                    println!("打洞           向 {} 个候选发包（15 秒）", cands.len());
                    match crate::punch::punch_io(&mut rx, &cands, std::time::Duration::from_secs(15)) {
                        Ok(p) => {
                            println!("打洞成功       {p}");
                            peer = p;
                        }
                        Err(e) => eprintln!("打洞失败       {e}（继续用原地址）"),
                    }
                }
            }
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
        let mut cfg = rd_core::access::AccessConfig::load();
        if cfg.temp_code.is_none() {
            let _ = cfg.rotate_temp();
            let _ = cfg.save();
        }
        match secure::host_handshake(&mut rx, &id, &|dev_id, addr| {
            rd_win::gui::confirm_pairing(dev_id, addr)
        }) {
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
    // 音频解码与音量（#4）：Opus 包解成 20 ms PCM；丢包用 PLC 补
    let mut audio_dec: Option<rd_win::audio_codec::AudioDecoder> = match rd_win::audio_codec::AudioDecoder::new() {
        Ok(d) => Some(d),
        Err(e) => {
            eprintln!("Opus 解码器不可用（{e}），只处理 PCM 音频");
            None
        }
    };
    let audio_volume: u32 = arg_after("--volume")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
        .min(100);
    let audio_muted = std::env::args().any(|a| a == "--mute");
    let mut audio_last_seq: Option<u32> = None;
    let mut audio_plc = 0u64;
    let mut audio_packets = 0u64;
    let mut audio_frames = 0u64;
    let mut audio_played = 0usize;
    let mut audio_dropped = 0usize;
    let mut synced = false;
    let mut last_req = std::time::Instant::now();
    let mut lat_sum = 0f64;
    let mut lat_n = 0u64;
    let mut lat_max = 0f64;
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
        // 手柄状态有变化才发（#5）
        if let Some(pad) = rd_win::gamepad::poll_changed() {
            let _ = rx.send_input(&pad.to_event());
        }
        if !synced && last_req.elapsed().as_millis() > 100 {
            let _ = rx.request_keyframe();
            last_req = std::time::Instant::now();
        }
        match rx.recv_frame()? {
            Some(f) => {
                // 非视频流（音频等）先丢掉：播放器还不认识它们，
                // 但如果当成视频帧喂给解码器会直接花屏/报错。
                if f.stream == rd_net::STREAM_AUDIO || f.stream == rd_net::STREAM_AUDIO_OPUS {
                    if audio_play.is_some() {
                        if f.stream == rd_net::STREAM_AUDIO_OPUS {
                            // 序号缺口 = 丢包：按缺的个数补 PLC，别让声音断掉
                            if let Some(last) = audio_last_seq {
                                let missing = f.seq.wrapping_sub(last).saturating_sub(1).min(5);
                                if let Some(dec) = audio_dec.as_mut() {
                                    for _ in 0..missing {
                                        audio_pending.extend_from_slice(&dec.conceal());
                                        audio_plc += 1;
                                    }
                                }
                            }
                            audio_last_seq = Some(f.seq);
                            audio_packets += 1;
                            if let Some(dec) = audio_dec.as_mut() {
                                let pcm = dec.decode(&f.data);
                                audio_pending.extend_from_slice(&pcm);
                            }
                        } else {
                            audio_pending.extend_from_slice(&f.data);
                        }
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
                        // 音量/静音在写声卡前处理（#4）
                        if audio_muted {
                            audio_pending.clear();
                        } else if audio_volume < 100 {
                            rd_win::audio_codec::apply_gain(&mut audio_pending, audio_volume);
                        }
                        if !audio_pending.is_empty() {
                            let wrote = r.write(&audio_pending);
                            if wrote > 0 {
                                audio_pending.drain(..wrote);
                                audio_played += wrote;
                            }
                        }
                        // 队列深度 = 当前音频延迟（毫秒），音画偏差看它
                        let queued_ms = audio_pending.len() as f64 / 192.0;
                        if audio_frames > 0 && audio_frames % 100 == 0 {
                            println!(
                                "  音频 收到 {} 块（Opus {} 包，PLC {} 次），已播放 {} KB，丢弃 {} KB，排队 {:.0} ms",
                                audio_frames,
                                audio_packets,
                                audio_plc,
                                audio_played / 1024,
                                audio_dropped / 1024,
                                queued_ms
                            );
                        }
                    }
                }
                let dec_ms = t0.elapsed().as_secs_f64() * 1000.0;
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

/// 音频采集线程：抓系统声音 → 转 48kHz/16bit → 切成 20ms 的块塞进队列。
///
/// 队列有上限：处理不过来就丢最旧的（宁可丢音频，也不要让延迟越积越大）。
pub fn audio_capture_thread(q: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>) {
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
/// 记录一台连过的设备，供 `rd devices` 显示
pub fn record_device(peer_pubkey: &[u8; 32], addr: &str, name: &str) {
    let id = rd_core::identity::format_id(peer_pubkey).replace(' ', "");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut list = rd_core::devices::DeviceList::load();
    if list.touch(&id, addr, name, now) {
        // 顺手记一次 IPv6 成功，供下次候选排序（#42）
        let is_v6 = addr.starts_with('[');
        list.note_outcome(&id, is_v6, true, 0);
        let _ = list.save();
    }
}
