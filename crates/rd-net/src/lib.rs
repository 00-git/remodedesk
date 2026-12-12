//! 传输层 v1：裸 UDP + 分片 + 序号。
//!
//! 这版故意不做拥塞控制和 FEC —— 先把「包能过去、能重组、丢包看得见」跑通，
//! 之后整体换成 WebRTC 时，这层的统计口径可以复用。
//!
//! 包头（16 字节，大端）：
//! ```text
//! 0..2   magic 0x5244 ("RD")
//! 2      version
//! 3      flags   bit0=关键帧  bit1=最后一包
//! 4..8   seq (帧序号)
//! 8..10  frag_idx
//! 10..12 frag_cnt
//! 12..14 payload_len
//! 14..16 保留
//! ```

pub mod stun;
pub mod netdiag;
pub mod lan;
pub mod mdns;
pub mod groupsync;
pub mod mqtt;
pub mod dht;
pub mod signaling;
pub mod candidate;
pub mod rendezvous;

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};

/// Windows 的 UDP 有个坑：收到 ICMP 端口不可达后，socket 会把
/// `WSAECONNRESET(10054)` latch 住，之后 `recv` 一直报错，真正的数据也读不到。
/// 唯一干净的解法是关掉 `SIO_UDP_CONNRESET`。
#[cfg(windows)]
fn disable_udp_connreset(sock: &UdpSocket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    unsafe extern "system" {
        fn WSAIoctl(
            s: usize,
            code: u32,
            inbuf: *mut core::ffi::c_void,
            inlen: u32,
            outbuf: *mut core::ffi::c_void,
            outlen: u32,
            bytes_returned: *mut u32,
            overlapped: *mut core::ffi::c_void,
            completion: *mut core::ffi::c_void,
        ) -> i32;
    }

    let handle = sock.as_raw_socket() as usize;
    let mut enable: u32 = 0; // FALSE = 关闭该行为
    let mut returned = 0u32;
    let rc = unsafe {
        WSAIoctl(
            handle,
            SIO_UDP_CONNRESET,
            &mut enable as *mut u32 as *mut core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn disable_udp_connreset(_sock: &UdpSocket) -> io::Result<()> {
    Ok(())
}

/// 加大收包缓冲。默认 SO_RCVBUF 只有 64KB 左右，1080p60 跑 12 Mbps 时
/// 解码耗时会阻塞收包，缓冲一满 Windows 直接丢包（表现为解码错误和花屏）。
#[cfg(windows)]
fn set_large_recv_buffer(sock: &UdpSocket, bytes: usize) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_RCVBUF: i32 = 0x1002;
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, name: i32, val: *const u8, len: i32) -> i32;
    }

    let handle = sock.as_raw_socket() as usize;
    let v = bytes as i32;
    let rc = unsafe {
        setsockopt(
            handle,
            SOL_SOCKET,
            SO_RCVBUF,
            &v as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_large_recv_buffer(_sock: &UdpSocket, _bytes: usize) -> io::Result<()> {
    Ok(())
}

pub const MAGIC: u16 = 0x5244;
pub const VERSION: u8 = 2;
pub const HEADER_LEN: usize = 24;
pub const MAX_PAYLOAD: usize = 1200;
/// 探测失败时允许降到的最小分片
pub const MIN_PAYLOAD: usize = 800;

pub const FLAG_KEYFRAME: u8 = 0b0000_0001;
pub const FLAG_LAST: u8 = 0b0000_0010;
/// 该帧的 payload 是密文（见 crate::crypto）
pub const FLAG_ENCRYPTED: u8 = 0b0000_0100;

/// 流编号常量（见 issue #22）
pub const STREAM_VIDEO: u16 = 0;
pub const STREAM_AUDIO: u16 = 1;
/// Opus 编码的音频（#4）：20 ms 一包，解出来仍是 48k/16bit/2ch
pub const STREAM_AUDIO_OPUS: u16 = 4;
pub const STREAM_INPUT: u16 = 2;
pub const STREAM_FILE: u16 = 3;

/// 控制包加密封装的前缀字节（明文控制包不会以它开头）
pub const ENC_MAGIC: u8 = 0x45;
/// 控制包信封头长度：1 字节 magic + 8 字节计数器
pub const ENC_HDR: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub flags: u8,
    pub seq: u32,
    pub frag_idx: u16,
    pub frag_cnt: u16,
    pub payload_len: u16,
    /// 发送时刻（Unix 微秒）。同机测试可直接算单向延迟。
    pub ts_us: u64,
    /// 流编号：0=视频（默认），1=音频，2=输入，3=文件。
    /// 占用原本空着的 14..16 字节，旧包该处为 0，天然兼容成视频流。
    pub stream: u16,
}

impl Header {
    pub fn new(
        seq: u32,
        frag_idx: u16,
        frag_cnt: u16,
        keyframe: bool,
        last: bool,
        len: usize,
        ts_us: u64,
    ) -> Self {
        let mut flags = 0u8;
        if keyframe {
            flags |= FLAG_KEYFRAME;
        }
        if last {
            flags |= FLAG_LAST;
        }
        Self {
            flags,
            seq,
            frag_idx,
            frag_cnt,
            payload_len: len as u16,
            ts_us,
            stream: STREAM_VIDEO,
        }
    }

    /// 指定流编号（链式调用）
    pub fn with_stream(mut self, stream: u16) -> Self {
        self.stream = stream;
        self
    }

    pub fn keyframe(&self) -> bool {
        self.flags & FLAG_KEYFRAME != 0
    }
    pub fn last(&self) -> bool {
        self.flags & FLAG_LAST != 0
    }
    pub fn encrypted(&self) -> bool {
        self.flags & FLAG_ENCRYPTED != 0
    }

    pub fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..2].copy_from_slice(&MAGIC.to_be_bytes());
        b[2] = VERSION;
        b[3] = self.flags;
        b[4..8].copy_from_slice(&self.seq.to_be_bytes());
        b[8..10].copy_from_slice(&self.frag_idx.to_be_bytes());
        b[10..12].copy_from_slice(&self.frag_cnt.to_be_bytes());
        b[12..14].copy_from_slice(&self.payload_len.to_be_bytes());
        b[14..16].copy_from_slice(&self.stream.to_be_bytes());
        b[16..24].copy_from_slice(&self.ts_us.to_be_bytes());
        b
    }

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < HEADER_LEN {
            return None;
        }
        if u16::from_be_bytes([b[0], b[1]]) != MAGIC || b[2] != VERSION {
            return None;
        }
        Some(Self {
            flags: b[3],
            seq: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            frag_idx: u16::from_be_bytes([b[8], b[9]]),
            frag_cnt: u16::from_be_bytes([b[10], b[11]]),
            payload_len: u16::from_be_bytes([b[12], b[13]]),
            stream: u16::from_be_bytes([b[14], b[15]]),
            ts_us: u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        })
    }
}

/// 当前 Unix 微秒时间戳。
/// 帧加密的 nonce：高 24 位放流编号，低 40 位放帧序号。
///
/// 为什么必须加流前缀：多路复用之后两条流会有相同的帧序号。
/// 如果 nonce 只用序号，同一个密钥上就会出现重复 nonce，
/// ChaCha20-Poly1305 的密钥流被复用 → 既泄密又可被伪造。
pub fn nonce_seq(stream: u16, seq: u32) -> u64 {
    ((stream as u64) << 40) | (seq as u64 & 0x0000_00FF_FFFF_FFFF)
}

pub fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// 把一帧拆成若干 UDP 包。
pub fn fragment(seq: u32, keyframe: bool, data: &[u8], ts_us: u64) -> Vec<Vec<u8>> {
    fragment_with(STREAM_VIDEO, seq, keyframe, false, data, ts_us)
}

/// 按流编号拆分（明文路径，音频/文件用）。
pub fn fragment_stream(
    stream: u16,
    seq: u32,
    keyframe: bool,
    data: &[u8],
    ts_us: u64,
) -> Vec<Vec<u8>> {
    fragment_with(stream, seq, keyframe, false, data, ts_us)
}

/// 同上，但可指定 payload 是否为密文（加密后需要打 FLAG_ENCRYPTED）。
pub fn fragment_with(
    stream: u16,
    seq: u32,
    keyframe: bool,
    encrypted: bool,
    data: &[u8],
    ts_us: u64,
) -> Vec<Vec<u8>> {
    fragment_with_cap(stream, seq, keyframe, encrypted, MAX_PAYLOAD, data, ts_us)
}

/// 同上，但分片上限可调（MTU 探测后下调，避免 IPv6 分片）
pub fn fragment_with_cap(
    stream: u16,
    seq: u32,
    keyframe: bool,
    encrypted: bool,
    cap: usize,
    data: &[u8],
    ts_us: u64,
) -> Vec<Vec<u8>> {
    let cap = cap.clamp(MIN_PAYLOAD, MAX_PAYLOAD);
    let total = data.len().div_ceil(cap).max(1);
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let start = i * cap;
        let end = (start + cap).min(data.len());
        let chunk = &data[start..end];
        let mut h = Header::new(
            seq,
            i as u16,
            total as u16,
            keyframe,
            i == total - 1,
            chunk.len(),
            ts_us,
        );
        h.stream = stream;
        if encrypted {
            h.flags |= FLAG_ENCRYPTED;
        }
        let mut pkt = Vec::with_capacity(HEADER_LEN + chunk.len());
        pkt.extend_from_slice(&h.to_bytes());
        pkt.extend_from_slice(chunk);
        out.push(pkt);
    }
    out
}

/// 把控制包封进加密信封：`[0x45][计数器 u64][密文+tag]`。
/// `to_server` = 方向是"控制端→被控端"（c2s）；否则是"被控端→控制端"。
pub fn seal_ctl(session: &rd_core::handshake::Session, to_server: bool, ctr: u64, plain: &[u8]) -> Vec<u8> {
    let ct = if to_server {
        session.seal_ctl_c2s(ctr, plain)
    } else {
        session.seal_ctl_s2c(ctr, plain)
    };
    match ct {
        Some(ct) => {
            let mut v = Vec::with_capacity(ENC_HDR + ct.len());
            v.push(ENC_MAGIC);
            v.extend_from_slice(&ctr.to_le_bytes());
            v.extend_from_slice(&ct);
            v
        }
        None => Vec::new(),
    }
}

/// 解控制包信封；`last` 用于拒绝重放。返回明文。
pub fn open_ctl(
    session: &rd_core::handshake::Session,
    to_server: bool,
    buf: &[u8],
    last: &mut u64,
) -> Option<Vec<u8>> {
    if buf.len() < ENC_HDR + 16 || buf[0] != ENC_MAGIC {
        return None;
    }
    let ctr = u64::from_le_bytes(buf[1..9].try_into().ok()?);
    if ctr <= *last {
        return None; // 重放
    }
    let pt = if to_server {
        session.open_ctl_c2s(ctr, &buf[ENC_HDR..])
    } else {
        session.open_ctl_s2c(ctr, &buf[ENC_HDR..])
    }?;
    *last = ctr;
    Some(pt)
}

pub struct UdpSender {
    sock: UdpSocket,
    peer: SocketAddr,
    pub packets_sent: u64,
    pub bytes_sent: u64,
    /// 握手完成后的会话密钥；设置后帧与控制包全部加密
    session: Option<std::sync::Arc<rd_core::handshake::Session>>,
    /// 单个分片的 payload 上限（MTU 探测后可下调）
    payload_cap: usize,
}

/// 接收端喊「给我一个 IDR」用的控制包。
pub const KEYFRAME_REQUEST: &[u8] = b"RDKF";
/// 时钟同步：ping/pong 用来估计两台机器的时钟偏移，
/// 否则跨机算出来的延迟完全不可信（实测两台机器差了 1.7 秒）。
/// 接收端反馈给发送端的目标帧率（自适应节流）
pub const RATE: &[u8] = b"RDRT";
pub const PING: &[u8] = b"RDPG";
/// MTU 探测：`RDMT` + u32 长度 + 填充
pub const MTU_PROBE: &[u8] = b"RDMT";
/// MTU 探测应答
pub const MTU_ACK: &[u8] = b"RDMA";
pub const PONG: &[u8] = b"RDPO";

/// 双栈 socket 往 IPv4 地址发包时需要 v4-mapped 形式，否则 Windows 报 10047
fn compat(sock: &UdpSocket, addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => {
            let is_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
            if is_v6 {
                SocketAddr::new(std::net::IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            } else {
                addr
            }
        }
        _ => addr,
    }
}

/// 绑定端口：优先双栈，失败退回 IPv4
fn bind_dual(port: u16) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    if let Ok(sock) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        // Windows 的默认值不可依赖，必须显式关掉 V6ONLY
        let _ = sock.set_only_v6(false);
        let addr: SocketAddr = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
        if sock.bind(&addr.into()).is_ok() {
            return Ok(sock.into());
        }
    }
    UdpSocket::bind(("0.0.0.0", port))
}

/// 主动连接时按对端地址族绑定
fn bind_for_peer(peer: SocketAddr) -> io::Result<UdpSocket> {
    match peer {
        SocketAddr::V6(_) => UdpSocket::bind("[::]:0"),
        SocketAddr::V4(_) => UdpSocket::bind("0.0.0.0:0"),
    }
}

impl UdpSender {
    /// 当前分片上限
    pub fn payload_cap(&self) -> usize {
        self.payload_cap
    }

    /// 调整分片上限（MTU 探测后调用）
    pub fn set_payload_cap(&mut self, cap: usize) {
        self.payload_cap = cap.clamp(MIN_PAYLOAD, MAX_PAYLOAD);
    }

    /// 发送端探测 MTU：从当前上限开始逐个尺寸试发，收到 RDMA 即采用
    pub fn probe_mtu(&mut self) -> Option<usize> {
        let mut sizes = vec![self.payload_cap, 1000, 800];
        sizes.retain(|s| *s >= MIN_PAYLOAD && *s <= MAX_PAYLOAD);
        sizes.dedup();
        for cap in sizes {
            let mut pkt = vec![0u8; HEADER_LEN + cap];
            pkt[..4].copy_from_slice(MTU_PROBE);
            pkt[4..8].copy_from_slice(&(cap as u32).to_le_bytes());
            let mut ok = false;
            for _ in 0..3 {
                if self.sock.send(&pkt).is_err() {
                    break;
                }
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(120);
                while std::time::Instant::now() < deadline {
                    let mut buf = [0u8; 64];
                    match self.sock.recv(&mut buf) {
                        Ok(n) if n >= 4 && &buf[..4] == MTU_ACK => {
                            ok = true;
                            break;
                        }
                        Ok(_) => continue,
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                    }
                }
                if ok {
                    break;
                }
            }
            if ok {
                self.set_payload_cap(cap);
                return Some(cap);
            }
        }
        None
    }
    /// 只绑定端口、暂不连接：被控端要先等控制端找上门，知道对方地址后再 connect。
    ///
    /// 优先双栈（`[::]` + IPV6_V6ONLY=0），失败退回 IPv4——同时支持 IPv4/IPv6 对端。
    pub fn bind(port: u16) -> io::Result<Self> {
        let sock = bind_dual(port)?;
        disable_udp_connreset(&sock)?;
        sock.set_nonblocking(true)?;
        Ok(Self {
            sock,
            peer: SocketAddr::from(([0, 0, 0, 0], 0)),
            packets_sent: 0,
            bytes_sent: 0,
            session: None,
            payload_cap: MAX_PAYLOAD,
        })
    }

    /// 本机绑定地址（打洞/诊断用）
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    /// 握手完成后锁定对端地址（之后 send 就走这个地址）
    pub fn connect_to(&mut self, peer: SocketAddr) -> io::Result<()> {
        self.sock.connect(peer)?;
        // 连接后恢复非阻塞：控制包轮询不能卡住发送循环
        self.sock.set_nonblocking(true)?;
        self.peer = peer;
        Ok(())
    }

    /// 握手阶段用：从任意地址收一个包（未连接状态）
    pub fn recv_raw_from(&self, timeout_ms: u64) -> Option<(Vec<u8>, SocketAddr)> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        let mut buf = [0u8; 2048];
        loop {
            if let Ok((n, from)) = self.sock.recv_from(&mut buf) {
                return Some((buf[..n].to_vec(), from));
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    /// 握手阶段用：向指定地址原样发包（未连接状态）
    pub fn send_raw_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<()> {
        self.sock.send_to(data, compat(&self.sock, addr)).map(|_| ())
    }

    pub fn connect(peer: SocketAddr) -> io::Result<Self> {
        // 按对端地址族绑定：IPv6 对端必须用 IPv6 socket
        let sock = bind_for_peer(peer)?;
        sock.connect(peer)?;
        disable_udp_connreset(&sock)?;
        // 控制包是非阻塞轮询的，不能卡住发送循环
        sock.set_nonblocking(true)?;
        Ok(Self {
            sock,
            peer,
            packets_sent: 0,
            bytes_sent: 0,
            session: None,
            payload_cap: MAX_PAYLOAD,
        })
    }

    /// 握手完成后装上会话密钥：此后帧与控制包都会加密
    pub fn set_session(&mut self, s: std::sync::Arc<rd_core::handshake::Session>) {
        self.session = Some(s);
    }

    pub fn is_secure(&self) -> bool {
        self.session.is_some()
    }

    /// 对端身份公钥（握手后才有）；用于查授权列表里的权限
    pub fn peer_pubkey(&self) -> Option<[u8; 32]> {
        self.session.as_ref().map(|s| s.peer_pubkey)
    }

    /// 握手阶段用：原样发一个包（不加密）
    pub fn send_raw(&self, data: &[u8]) -> io::Result<()> {
        self.sock.send(data).map(|_| ())
    }

    /// 握手阶段用：等一个包，最多等 timeout_ms。socket 是非阻塞的，这里自旋。
    pub fn recv_raw(&self, timeout_ms: u64) -> Option<Vec<u8>> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        let mut buf = [0u8; 2048];
        loop {
            if let Ok(n) = self.sock.recv(&mut buf) {
                return Some(buf[..n].to_vec());
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// 对端有没有请求关键帧。发送端每帧调用一次（非阻塞）。
    pub fn poll_keyframe_request(&self) -> bool {
        matches!(self.poll_control(), Some(v) if v.as_slice() == KEYFRAME_REQUEST)
    }

    /// 读接收端反馈的目标帧率（非阻塞）。
    pub fn poll_rate(&self) -> Option<u16> {
        match self.poll_control() {
            Some(v) if v.len() == 6 && v.starts_with(RATE) => {
                Some(u16::from_le_bytes([v[4], v[5]]))
            }
            _ => None,
        }
    }

    /// 回一个时钟同步包：把对端送来的 t0 原样带回，并附上本机时间。
    pub fn send_pong(&self, t0: u64) -> io::Result<()> {
        let mut buf = Vec::with_capacity(20);
        buf.extend_from_slice(PONG);
        buf.extend_from_slice(&t0.to_le_bytes());
        buf.extend_from_slice(&now_us().to_le_bytes());
        self.sock.send(&buf).map(|_| ())
    }

    /// 取一个控制包（非阻塞）。没有就返回 None。
    pub fn poll_control(&self) -> Option<Vec<u8>> {
        let mut buf = [0u8; 64];
        match self.sock.recv(&mut buf) {
            Ok(n) => Some(buf[..n].to_vec()),
            Err(_) => None,
        }
    }

    /// 发一帧，返回拆出的包数。
    pub fn send_frame(&mut self, seq: u32, keyframe: bool, data: &[u8]) -> io::Result<u32> {
        let ts = now_us();
        self.send_frame_at(seq, keyframe, data, ts)
    }

    /// 带时间戳发送（时间戳取"采集时刻"，这样对端算出来的是采集→到达）。
    pub fn send_frame_at(
        &mut self,
        seq: u32,
        keyframe: bool,
        data: &[u8],
        ts_us: u64,
    ) -> io::Result<u32> {
        self.send_stream(STREAM_VIDEO, seq, keyframe, data, ts_us)
    }

    /// 往指定流发一帧（音频/文件）。加密时 nonce 用 (stream, seq) 组合。
    pub fn send_stream(
        &mut self,
        stream: u16,
        seq: u32,
        keyframe: bool,
        data: &[u8],
        ts_us: u64,
    ) -> io::Result<u32> {
        let packets = match &self.session {
            Some(s) => {
                // 帧的 payload 整体加密：明文是 [ts_us(8)][data]，nonce 用帧序号
                let mut plain = Vec::with_capacity(8 + data.len());
                plain.extend_from_slice(&ts_us.to_le_bytes());
                plain.extend_from_slice(data);
                match s.seal_s2c(nonce_seq(stream, seq), &plain) {
                    Some(ct) => fragment_with_cap(stream, seq, keyframe, true, self.payload_cap, &ct, ts_us),
                    None => return Ok(0),
                }
            }
            None => fragment_with_cap(stream, seq, keyframe, false, self.payload_cap, data, ts_us),
        };
        for p in &packets {
            // socket 是非阻塞的，发送缓冲满时 send 会返回 WouldBlock(10035)。
            // 这种情况不能当成致命错误退出（客户端刚启动、瞬时突发都会触发），
            // 短暂等待后重试，实在不行才丢包继续。
            let mut tries = 0;
            loop {
                match self.sock.send(p) {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tries += 1;
                        if tries > 50 {
                            // 约 50ms 还发不出去，直接放弃这个分片，避免卡死整个流
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(e) => return Err(e),
                }
            }
            self.packets_sent += 1;
            self.bytes_sent += p.len() as u64;
        }
        Ok(packets.len() as u32)
    }
}

#[derive(Debug)]
pub struct ReassembledFrame {
    /// 流编号（0=视频）
    pub stream: u16,
    pub seq: u32,
    pub keyframe: bool,
    pub data: Vec<u8>,
    /// 发送端的发送时刻（Unix 微秒）
    pub ts_us: u64,
}

/// 单条流的重组状态
#[derive(Default)]
struct StreamState {
    cur_seq: Option<u32>,
    parts: HashMap<u16, Vec<u8>>,
    frag_cnt: u16,
    keyframe: bool,
    ts_us: u64,
}

/// 按 (流, 帧序号) 重组。乱序、重复、缺片都处理；缺片直接丢弃整帧（不阻塞后续）。
///
/// 每条流独立：文件传输丢包不会拖垮视频，音频也不会被视频的大帧卡住。
#[derive(Default)]
pub struct Assembler {
    streams: HashMap<u16, StreamState>,
    pub dropped_incomplete: u64,
    pub frames: u64,
    /// 同时跟踪的流数上限，防止伪造 stream_id 撑爆内存
    pub max_streams: usize,
}

impl Assembler {
    pub fn new() -> Self {
        Self {
            streams: HashMap::new(),
            dropped_incomplete: 0,
            frames: 0,
            max_streams: 8,
        }
    }

    pub fn push(&mut self, h: Header, payload: &[u8]) -> Option<ReassembledFrame> {
        let limit = self.max_streams.max(1);
        if !self.streams.contains_key(&h.stream) {
            if self.streams.len() >= limit {
                // 淘汰最旧的一条流（序号最小），避免被恶意 stream_id 撑爆
                if let Some(k) = self
                    .streams
                    .iter()
                    .min_by_key(|(_, s)| s.cur_seq.unwrap_or(u32::MAX))
                    .map(|(k, _)| *k)
                {
                    self.streams.remove(&k);
                }
            }
            self.streams.insert(h.stream, StreamState::default());
        }

        let st = self.streams.get_mut(&h.stream)?;

        match st.cur_seq {
            Some(cur) if h.seq < cur => return None, // 迟到的旧帧，丢
            Some(cur) if h.seq > cur => {
                if !st.parts.is_empty() {
                    self.dropped_incomplete += 1;
                }
                st.parts.clear();
            }
            _ => {}
        }

        if st.cur_seq != Some(h.seq) {
            st.cur_seq = Some(h.seq);
            st.frag_cnt = h.frag_cnt;
            st.keyframe = h.keyframe();
            st.ts_us = h.ts_us;
            st.parts.clear();
        }

        st.parts.insert(h.frag_idx, payload.to_vec());
        if st.parts.len() < st.frag_cnt as usize {
            return None;
        }

        let mut data = Vec::new();
        for i in 0..st.frag_cnt {
            match st.parts.get(&i) {
                Some(p) => data.extend_from_slice(p),
                None => {
                    self.dropped_incomplete += 1;
                    st.parts.clear();
                    return None;
                }
            }
        }
        st.parts.clear();
        self.frames += 1;
        Some(ReassembledFrame {
            stream: h.stream,
            seq: h.seq,
            keyframe: st.keyframe,
            data,
            ts_us: st.ts_us,
        })
    }
}

pub struct UdpReceiver {
    sock: UdpSocket,
    buf: Vec<u8>,
    pub asm: Assembler,
    pub packets_recv: u64,
    pub bytes_recv: u64,
    pub last_peer: Option<SocketAddr>,
    /// 本机时间 + offset ≈ 发送端时间（由 ping/pong 估计）
    clock_offset_us: i64,
    /// 最近的 (rtt, 偏移) 样本：只信 rtt 最小的那次（排队越少越准）
    offset_samples: Vec<(u64, i64)>,
    /// 握手完成后的会话密钥；设置后只接受加密包
    session: Option<std::sync::Arc<rd_core::handshake::Session>>,
    /// 已接受的控制包计数器（防重放，UdpReceiver 侧使用）
    ctl_in_last: std::cell::Cell<u64>,
    /// 分片上限（与发送端一致，仅记录探测结果）
    payload_cap: usize,
}

impl UdpReceiver {
    pub fn bind(port: u16) -> io::Result<Self> {
        let sock = bind_dual(port)?;
        disable_udp_connreset(&sock)?;
        // 8MB 缓冲：够 60fps 下积压半秒的包，避免解码期间溢出丢包
        let _ = set_large_recv_buffer(&sock, 8 * 1024 * 1024);
        sock.set_read_timeout(Some(std::time::Duration::from_millis(500)))?;
        Ok(Self {
            sock,
            buf: vec![0u8; 65536],
            asm: Assembler::new(),
            packets_recv: 0,
            bytes_recv: 0,
            last_peer: None,
            clock_offset_us: 0,
            offset_samples: Vec::new(),
            session: None,
            ctl_in_last: std::cell::Cell::new(0),
            payload_cap: MAX_PAYLOAD,
        })
    }

    /// 本机绑定地址（打洞/诊断用）
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    /// 握手完成后装上会话密钥：此后只接受加密包，发出的控制包也加密
    pub fn set_session(&mut self, s: std::sync::Arc<rd_core::handshake::Session>) {
        self.session = Some(s);
    }

    /// 握手阶段用：向指定地址原样发一个包（不加密）
    pub fn send_raw_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<()> {
        self.sock.send_to(data, compat(&self.sock, peer)).map(|_| ())
    }

    /// 握手阶段用：等一个包，返回 (数据, 对端地址)
    pub fn recv_raw(&mut self, timeout_ms: u64) -> Option<(Vec<u8>, SocketAddr)> {
        let _ = self.set_read_timeout_ms(timeout_ms);
        if let Ok((n, from)) = self.sock.recv_from(&mut self.buf) {
            let data = self.buf[..n].to_vec();
            self.last_peer = Some(from);
            return Some((data, from));
        }
        None
    }

    pub fn is_secure(&self) -> bool {
        self.session.is_some()
    }

    /// 本机时间 + offset ≈ 发送端时间
    pub fn clock_offset_us(&self) -> i64 {
        self.clock_offset_us
    }

    /// 告诉发送端"我现在最多能处理多少帧"，让它自适应节流。
    pub fn send_rate(&self, fps: u16) -> io::Result<()> {
        if let Some(p) = self.last_peer {
            let mut buf = Vec::with_capacity(6);
            buf.extend_from_slice(RATE);
            buf.extend_from_slice(&fps.to_le_bytes());
            self.sock.send_to(&buf, compat(&self.sock, p))?;
        }
        Ok(())
    }

    /// 发一次时钟同步请求。
    pub fn send_ping(&self) -> io::Result<()> {
        if let Some(p) = self.last_peer {
            let mut buf = Vec::with_capacity(12);
            buf.extend_from_slice(PING);
            buf.extend_from_slice(&now_us().to_le_bytes());
            self.sock.send_to(&buf, compat(&self.sock, p))?;
        }
        Ok(())
    }

    /// 朝最近的发送端喊一嗓子：给我一个 IDR。
    pub fn request_keyframe(&self) -> io::Result<()> {
        if let Some(p) = self.last_peer {
            self.sock.send_to(KEYFRAME_REQUEST, compat(&self.sock, p))?;
        }
        Ok(())
    }

    /// 发一个输入事件给对端（走同一条控制通道）。
    pub fn send_input(&self, ev: &rd_core::input::InputEvent) -> io::Result<()> {
        if let Some(p) = self.last_peer {
            self.sock.send_to(&ev.encode(), compat(&self.sock, p))?;
        }
        Ok(())
    }

    /// 调收包超时（播放器里要短，避免卡住 UI 线程）。
    pub fn set_read_timeout_ms(&self, ms: u64) -> io::Result<()> {
        self.sock.set_read_timeout(Some(std::time::Duration::from_millis(ms)))
    }

    pub fn recv_frame(&mut self) -> io::Result<Option<ReassembledFrame>> {
        loop {
            let (n, from) = match self.sock.recv_from(&mut self.buf) {
                Ok(v) => v,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
                {
                    return Ok(None)
                }
                // Windows：对端端口关闭后，下一次 recv 会拿到 ICMP 端口不可达映射的
                // WSAECONNRESET(10054)。UDP 上这不该是致命错误，忽略继续收。
                Err(e) if e.raw_os_error() == Some(10054) => return Ok(None),
                Err(e) => return Err(e),
            };
            self.last_peer = Some(from);
            self.packets_recv += 1;
            self.bytes_recv += n as u64;

            // ---- 有会话时：只接受加密包 ----
            if let Some(sess) = &self.session {
                // 加密控制包（输入/速率/心跳）
                if n >= ENC_HDR && self.buf[0] == ENC_MAGIC {
                    let mut last = self.ctl_in_last.get();
                    if let Some(pt) = open_ctl(sess, true, &self.buf[..n], &mut last) {
                        self.ctl_in_last.set(last);
                        if pt.len() == 20 && &pt[..4] == PONG {
                            let t0 = u64::from_le_bytes(pt[4..12].try_into().unwrap_or([0; 8]));
                            let t1 = u64::from_le_bytes(pt[12..20].try_into().unwrap_or([0; 8]));
                            self.on_pong(t0, t1);
                        }
                        // 其他控制包由调用方通过 poll 接口获取不到，这里仅做丢弃
                    }
                    continue;
                }
                // 加密帧
                let Some(h) = Header::parse(&self.buf[..n]) else {
                    continue;
                };
                if !h.encrypted() {
                    continue; // 明文帧一律丢弃，防注入
                }
                let payload_end = (HEADER_LEN + h.payload_len as usize).min(n);
                let payload = &self.buf[HEADER_LEN..payload_end];
                if let Some(f) = self.asm.push(h, payload) {
                    let Some(pt) = sess.open_s2c(nonce_seq(f.stream, f.seq), &f.data) else {
                        continue; // 解密失败：被篡改或伪造
                    };
                    if pt.len() < 8 {
                        continue;
                    }
                    let ts = u64::from_le_bytes(pt[..8].try_into().unwrap_or([0; 8]));
                    return Ok(Some(ReassembledFrame {
                        stream: f.stream,
                        seq: f.seq,
                        keyframe: f.keyframe,
                        data: pt[8..].to_vec(),
                        ts_us: ts,
                    }));
                }
                continue;
            }

            // ---- 无会话：明文路径 ----
            // 时钟同步回复：t0(对端发出) + t1(本机收到时刻)
            if n == 20 && &self.buf[..4] == PONG {
                let t0 = u64::from_le_bytes(self.buf[4..12].try_into().unwrap_or([0; 8]));
                let t1 = u64::from_le_bytes(self.buf[12..20].try_into().unwrap_or([0; 8]));
                self.on_pong(t0, t1);
                continue;
            }

            let Some(h) = Header::parse(&self.buf[..n]) else {
                continue;
            };
            let payload_end = (HEADER_LEN + h.payload_len as usize).min(n);
            let payload = &self.buf[HEADER_LEN..payload_end];
            if let Some(f) = self.asm.push(h, payload) {
                return Ok(Some(f));
            }
        }
    }

    /// 处理一次 pong：更新时钟偏移估计（只信 rtt 最小的样本）
    fn on_pong(&mut self, t0: u64, t1: u64) {
        let t3 = now_us();
        let rtt = t3.saturating_sub(t0) as i64;
        let sample = t1 as i64 - (t0 as i64 + rtt / 2);
        self.offset_samples.push((rtt as u64, sample));
        if self.offset_samples.len() > 8 {
            self.offset_samples.remove(0);
        }
        if let Some((_, best)) = self.offset_samples.iter().min_by_key(|(r, _)| *r) {
            self.clock_offset_us = *best;
        }
    }
}

#[cfg(test)]
mod secure_tests {
    use super::*;
    use rd_core::handshake::{ClientHandshake, HelloReply, HostHandshake, HostPolicy};
    use rd_core::identity::Identity;
    use std::sync::Arc;

    /// 跑一次进程内握手，返回（控制端会话，被控端会话）
    fn handshake_pair() -> (rd_core::handshake::Session, rd_core::handshake::Session) {
        let host_id = Identity::from_seed(&[7u8; 32]);
        let client_id = Identity::from_seed(&[8u8; 32]);
        let client_pub = client_id.public_key();
        let mut ch = ClientHandshake::new(&client_id, None).unwrap();
        let mut hh = HostHandshake::new(
            &host_id,
            HostPolicy {
                allow_control: true,
                codes: vec![],
                trusted: vec![rd_core::access::PairedDevice {
                    id: rd_core::identity::format_id(&client_pub).replace(' ', ""),
                    name: "测试设备".into(),
                    pk: client_pub.iter().map(|b| format!("{b:02x}")).collect(),
                    added: 0,
                    permission: rd_core::trust::Permission::Control,
                    assist: false,
                }],
            },
        );
        let reply = match hh.on_hello(&ch.hello()).unwrap() {
            HelloReply::Challenge(v) => v,
            HelloReply::Reject(_) => panic!("不应被拒绝"),
        };
        let auth = ch.on_reply(&reply).unwrap();
        let (ok, outcome) = hh.on_auth(&auth);
        let outcome = outcome.expect("host ok");
        let cs = ch.on_ok(&ok).expect("client ok");
        (cs, outcome.session)
    }

    #[test]
    fn dual_bind_can_reach_ipv6_loopback() {
        let sock = bind_dual(0).unwrap();
        let local = sock.local_addr().unwrap();
        assert!(local.is_ipv6(), "双栈绑定应得到 IPv6 socket，实际 {local}");
        let peer = std::net::UdpSocket::bind(("::1", 0)).unwrap();
        sock.send_to(b"x", peer.local_addr().unwrap()).unwrap();
    }

    #[test]
    fn encrypted_frame_roundtrip_over_udp() {
        let (client_session, host_session) = handshake_pair();
        let port: u16 = 45991;
        let mut rx = UdpReceiver::bind(port).expect("bind");
        rx.set_session(Arc::new(client_session));
        rx.set_read_timeout_ms(200).expect("timeout");

        let mut tx = UdpSender::connect(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
            .expect("connect");
        tx.set_session(Arc::new(host_session));

        let payload = b"encrypted payload that must survive";
        let ts = now_us();
        tx.send_frame_at(1, true, payload, ts).expect("send");

        let mut got = None;
        for _ in 0..20 {
            match rx.recv_frame() {
                Ok(Some(f)) => {
                    got = Some(f);
                    break;
                }
                Ok(None) => continue,
                Err(e) => panic!("recv error: {e}"),
            }
        }
        let f = got.expect("应当收到解密后的帧");
        assert_eq!(f.data, payload);
        assert!(f.keyframe);
        assert_eq!(f.ts_us, ts);
    }

    #[test]
    fn audio_stream_roundtrip_with_encryption() {
        let (client_session, host_session) = handshake_pair();
        let port: u16 = 45994;
        let mut rx = UdpReceiver::bind(port).expect("bind");
        rx.set_session(Arc::new(client_session));
        rx.set_read_timeout_ms(200).expect("timeout");

        let mut tx = UdpSender::connect(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
            .expect("connect");
        tx.set_session(Arc::new(host_session));

        let payload = vec![0xA5u8; 3840];
        let ts = now_us();
        tx.send_stream(STREAM_AUDIO, 7, false, &payload, ts)
            .expect("send");

        let mut got = None;
        for _ in 0..20 {
            match rx.recv_frame() {
                Ok(Some(f)) => {
                    got = Some(f);
                    break;
                }
                Ok(None) => continue,
                Err(e) => panic!("recv error: {e}"),
            }
        }
        let f = got.expect("应当收到音频帧");
        assert_eq!(f.stream, STREAM_AUDIO);
        assert_eq!(f.seq, 7);
        assert_eq!(f.data, payload);
    }

    #[test]
    fn plaintext_frame_rejected_when_session_set() {
        let (client_session, _host_session) = handshake_pair();
        let port: u16 = 45992;
        let mut rx = UdpReceiver::bind(port).expect("bind");
        rx.set_session(Arc::new(client_session));
        rx.set_read_timeout_ms(150).expect("timeout");

        let mut tx = UdpSender::connect(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
            .expect("connect");
        tx.send_frame_at(1, false, b"plaintext should be dropped", now_us())
            .expect("send");

        for _ in 0..10 {
            match rx.recv_frame() {
                Ok(Some(_)) => panic!("明文帧不应该被接受"),
                Ok(None) => continue,
                Err(e) => panic!("recv error: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod mux_tests {
    use super::*;

    fn pkt(stream: u16, seq: u32, idx: u16, cnt: u16, payload: &[u8]) -> (Header, Vec<u8>) {
        let h = Header::new(seq, idx, cnt, false, idx + 1 == cnt, payload.len(), 0)
            .with_stream(stream);
        (h, payload.to_vec())
    }

    #[test]
    fn streams_do_not_block_each_other() {
        let mut a = Assembler::new();

        // 视频流：2 个分片；音频流：1 个分片
        let (v0, p0) = pkt(STREAM_VIDEO, 1, 0, 2, b"video-part-0");
        let (a0, q0) = pkt(STREAM_AUDIO, 1, 0, 1, b"audio-frame");

        // 交错到达：视频只来一半，音频完整
        assert!(a.push(v0, &p0).is_none(), "视频还没齐");
        let audio = a.push(a0, &q0).expect("音频应当立刻重组出来");
        assert_eq!(audio.stream, STREAM_AUDIO);
        assert_eq!(audio.data, b"audio-frame");

        // 视频的另一半到了，视频也能出来，且不受音频影响
        let (v1, p1) = pkt(STREAM_VIDEO, 1, 1, 2, b"-part-1");
        let video = a.push(v1, &p1).expect("视频应当重组出来");
        assert_eq!(video.stream, STREAM_VIDEO);
        assert_eq!(video.data, b"video-part-0-part-1");
    }

    #[test]
    fn dropped_fragment_only_affects_its_own_stream() {
        let mut a = Assembler::new();

        // 视频流先来一片（后续会缺片）
        let (v0, p0) = pkt(STREAM_VIDEO, 5, 0, 2, b"orphan");
        assert!(a.push(v0, &p0).is_none());

        // 音频流照常完整到达
        let (a0, q0) = pkt(STREAM_AUDIO, 9, 0, 1, b"sound");
        let f = a.push(a0, &q0).expect("音频不应被视频的缺片拖住");
        assert_eq!(f.stream, STREAM_AUDIO);
        assert_eq!(f.data, b"sound");
    }

    #[test]
    fn stream_count_is_bounded() {
        let mut a = Assembler::new();
        a.max_streams = 2;
        for s in 0..5u16 {
            let (h, p) = pkt(s, 1, 0, 1, b"x");
            let _ = a.push(h, &p);
        }
        assert!(a.streams.len() <= 2, "流数量必须有上限，防止被伪造 stream_id 撑爆");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_stream_field_roundtrip_and_backward_compat() {
        // 指定流编号
        let h = Header::new(7, 0, 1, false, true, 100, 12345).with_stream(STREAM_AUDIO);
        let bytes = h.to_bytes();
        let back = Header::parse(&bytes).expect("parse");
        assert_eq!(back.stream, STREAM_AUDIO);

        // 旧包：14..16 恒为 0 → 解析成视频流（向后兼容）
        let mut old = Header::new(7, 0, 1, false, true, 100, 12345).to_bytes();
        old[14] = 0;
        old[15] = 0;
        assert_eq!(Header::parse(&old).unwrap().stream, STREAM_VIDEO);
    }

    #[test]
    fn header_roundtrip() {
        let h = Header::new(42, 3, 7, true, false, 1000, 0);
        assert_eq!(Header::parse(&h.to_bytes()), Some(h));
    }

    #[test]
    fn fragment_and_reassemble() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let pkts = fragment(7, true, &data, 0);
        assert_eq!(pkts.len(), 5);

        let mut asm = Assembler::new();
        let mut done = None;
        for p in &pkts {
            let h = Header::parse(p).unwrap();
            let payload = &p[HEADER_LEN..HEADER_LEN + h.payload_len as usize];
            if let Some(f) = asm.push(h, payload) {
                done = Some(f);
            }
        }
        let f = done.expect("should reassemble");
        assert_eq!(f.seq, 7);
        assert!(f.keyframe);
        assert_eq!(f.data, data);
    }

    #[test]
    fn out_of_order_and_duplicate() {
        let data: Vec<u8> = (0..3000u32).map(|i| (i % 253) as u8).collect();
        let pkts = fragment(1, false, &data, 0);
        let mut order: Vec<usize> = (0..pkts.len()).collect();
        order.reverse();

        let mut asm = Assembler::new();
        let mut done = None;
        for i in order {
            let p = &pkts[i];
            let h = Header::parse(p).unwrap();
            let payload = &p[HEADER_LEN..HEADER_LEN + h.payload_len as usize];
            if let Some(f) = asm.push(h, payload) {
                done = Some(f);
            }
        }
        assert_eq!(done.expect("reassemble").data, data);
    }

    #[test]
    fn missing_fragment_drops_frame() {
        let data = vec![9u8; 3000];
        let pkts = fragment(1, false, &data, 0);
        let mut asm = Assembler::new();
        let mut out = None;
        for (i, p) in pkts.iter().enumerate() {
            if i == 1 {
                continue; // 丢一片
            }
            let h = Header::parse(p).unwrap();
            let payload = &p[HEADER_LEN..HEADER_LEN + h.payload_len as usize];
            out = asm.push(h, payload);
        }
        assert!(out.is_none());
    }
}
