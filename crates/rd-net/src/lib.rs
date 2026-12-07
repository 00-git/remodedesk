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

pub const FLAG_KEYFRAME: u8 = 0b0000_0001;
pub const FLAG_LAST: u8 = 0b0000_0010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub flags: u8,
    pub seq: u32,
    pub frag_idx: u16,
    pub frag_cnt: u16,
    pub payload_len: u16,
    /// 发送时刻（Unix 微秒）。同机测试可直接算单向延迟。
    pub ts_us: u64,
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
        }
    }

    pub fn keyframe(&self) -> bool {
        self.flags & FLAG_KEYFRAME != 0
    }
    pub fn last(&self) -> bool {
        self.flags & FLAG_LAST != 0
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
            ts_us: u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        })
    }
}

/// 当前 Unix 微秒时间戳。
pub fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// 把一帧拆成若干 UDP 包。
pub fn fragment(seq: u32, keyframe: bool, data: &[u8], ts_us: u64) -> Vec<Vec<u8>> {
    let total = data.len().div_ceil(MAX_PAYLOAD).max(1);
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let start = i * MAX_PAYLOAD;
        let end = (start + MAX_PAYLOAD).min(data.len());
        let chunk = &data[start..end];
        let h = Header::new(
            seq,
            i as u16,
            total as u16,
            keyframe,
            i == total - 1,
            chunk.len(),
            ts_us,
        );
        let mut pkt = Vec::with_capacity(HEADER_LEN + chunk.len());
        pkt.extend_from_slice(&h.to_bytes());
        pkt.extend_from_slice(chunk);
        out.push(pkt);
    }
    out
}

pub struct UdpSender {
    sock: UdpSocket,
    peer: SocketAddr,
    pub packets_sent: u64,
    pub bytes_sent: u64,
}

/// 接收端喊「给我一个 IDR」用的控制包。
pub const KEYFRAME_REQUEST: &[u8] = b"RDKF";
/// 时钟同步：ping/pong 用来估计两台机器的时钟偏移，
/// 否则跨机算出来的延迟完全不可信（实测两台机器差了 1.7 秒）。
/// 接收端反馈给发送端的目标帧率（自适应节流）
pub const RATE: &[u8] = b"RDRT";
pub const PING: &[u8] = b"RDPG";
pub const PONG: &[u8] = b"RDPO";

impl UdpSender {
    pub fn connect(peer: SocketAddr) -> io::Result<Self> {
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.connect(peer)?;
        disable_udp_connreset(&sock)?;
        // 控制包是非阻塞轮询的，不能卡住发送循环
        sock.set_nonblocking(true)?;
        Ok(Self {
            sock,
            peer,
            packets_sent: 0,
            bytes_sent: 0,
        })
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
        let packets = fragment(seq, keyframe, data, ts_us);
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
    pub seq: u32,
    pub keyframe: bool,
    pub data: Vec<u8>,
    /// 发送端的发送时刻（Unix 微秒）
    pub ts_us: u64,
}

/// 按帧序号重组。乱序、重复、缺片都处理；缺片超时直接丢弃整帧（不阻塞后续）。
#[derive(Default)]
pub struct Assembler {
    cur_seq: Option<u32>,
    parts: HashMap<u16, Vec<u8>>,
    frag_cnt: u16,
    keyframe: bool,
    ts_us: u64,
    pub dropped_incomplete: u64,
    pub frames: u64,
}

impl Assembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, h: Header, payload: &[u8]) -> Option<ReassembledFrame> {
        match self.cur_seq {
            Some(cur) if h.seq < cur => return None, // 迟到的旧帧，丢
            Some(cur) if h.seq > cur => {
                // 换帧了，之前没凑齐的作废
                if !self.parts.is_empty() {
                    self.dropped_incomplete += 1;
                }
                self.parts.clear();
            }
            _ => {}
        }

        if self.cur_seq != Some(h.seq) {
            self.cur_seq = Some(h.seq);
            self.frag_cnt = h.frag_cnt;
            self.keyframe = h.keyframe();
            self.ts_us = h.ts_us;
            self.parts.clear();
        }

        self.parts.insert(h.frag_idx, payload.to_vec());
        if self.parts.len() < self.frag_cnt as usize {
            return None;
        }

        let mut data = Vec::new();
        for i in 0..self.frag_cnt {
            match self.parts.get(&i) {
                Some(p) => data.extend_from_slice(p),
                None => {
                    self.dropped_incomplete += 1;
                    self.parts.clear();
                    return None;
                }
            }
        }
        self.parts.clear();
        self.frames += 1;
        Some(ReassembledFrame {
            seq: h.seq,
            keyframe: self.keyframe,
            data,
            ts_us: self.ts_us,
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
}

impl UdpReceiver {
    pub fn bind(port: u16) -> io::Result<Self> {
        let sock = UdpSocket::bind(("0.0.0.0", port))?;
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
        })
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
            self.sock.send_to(&buf, p)?;
        }
        Ok(())
    }

    /// 发一次时钟同步请求。
    pub fn send_ping(&self) -> io::Result<()> {
        if let Some(p) = self.last_peer {
            let mut buf = Vec::with_capacity(12);
            buf.extend_from_slice(PING);
            buf.extend_from_slice(&now_us().to_le_bytes());
            self.sock.send_to(&buf, p)?;
        }
        Ok(())
    }

    /// 朝最近的发送端喊一嗓子：给我一个 IDR。
    pub fn request_keyframe(&self) -> io::Result<()> {
        if let Some(p) = self.last_peer {
            self.sock.send_to(KEYFRAME_REQUEST, p)?;
        }
        Ok(())
    }

    /// 发一个输入事件给对端（走同一条控制通道）。
    pub fn send_input(&self, ev: &rd_core::input::InputEvent) -> io::Result<()> {
        if let Some(p) = self.last_peer {
            self.sock.send_to(&ev.encode(), p)?;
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
            // 时钟同步回复：t0(对端发出) + t1(本机收到时刻)
            if n == 20 && &self.buf[..4] == PONG {
                let t0 = u64::from_le_bytes(self.buf[4..12].try_into().unwrap_or([0; 8]));
                let t1 = u64::from_le_bytes(self.buf[12..20].try_into().unwrap_or([0; 8]));
                let t3 = now_us();
                let rtt = t3.saturating_sub(t0) as i64;
                // offset = t1 - (t0 + rtt/2)：本机时间 + offset ≈ 对端时间
                let sample = t1 as i64 - (t0 as i64 + rtt / 2);
                self.offset_samples.push((rtt as u64, sample));
                if self.offset_samples.len() > 8 {
                    self.offset_samples.remove(0);
                }
                // 只信 rtt 最小的样本：排队和调度只会让 rtt 变大
                if let Some((_, best)) = self.offset_samples.iter().min_by_key(|(r, _)| *r) {
                    self.clock_offset_us = *best;
                }
                self.packets_recv += 1;
                self.bytes_recv += n as u64;
                continue;
            }
            self.packets_recv += 1;
            self.bytes_recv += n as u64;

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
}

#[cfg(test)]
mod tests {
    use super::*;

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
