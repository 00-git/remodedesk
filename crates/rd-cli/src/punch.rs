//! NAT 打洞：双方各自通过 STUN 拿到公网映射地址，交换后同时向对方发包。
//!
//! 原理：NAT 允许"从内部发出的包"在其映射表里开一个洞，回包就能进来。
//! 双方同时往外打，两边的洞就同时打开，连接建立。
//!
//! 对端如果是对称型 NAT（Symmetric），端口会按目标地址变化，这条路会失败——
//! 那种情况只能靠中转，不做（项目不运营中转）。

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const PROBE: &[u8] = b"RDPNCH";

/// 打洞前预警：用第二个 STUN 服务器复核映射，端口变了就是对称型 NAT（#16）
pub fn nat_precheck(sock: &UdpSocket, public: SocketAddr) -> Option<String> {
    for server in rd_net::stun::DEFAULT_SERVERS {
        let Ok(second) = rd_net::stun::query_on(sock, server) else {
            continue;
        };
        if second == public {
            continue;
        }
        if second.port() != public.port() {
            return Some(format!(
                "对称型 NAT：{server} 看到的端口是 {}，本机公网映射是 {}。\
                 陌生人之间打洞大概率失败，建议同局域网、开 IPv6 或用 Tailscale/ZeroTier 组网",
                second.port(),
                public
            ));
        }
        return None;
    }
    None
}

pub struct PunchResult {
    /// 打洞成功后，对端在**本机看来**的地址（用它发流）
    pub peer: SocketAddr,
}

/// 绑定本地端口并询问 STUN，返回 (socket, 公网地址, 本地地址)。
pub fn prepare(port: u16) -> Result<(UdpSocket, SocketAddr, SocketAddr), String> {
    let sock = UdpSocket::bind(("0.0.0.0", port))
        .map_err(|e| format!("绑定 UDP {port} 失败: {e}"))?;
    // 本地地址：绑的是 0.0.0.0，要看真正会被对端看到的那个网卡地址
    let local = {
        let probe = UdpSocket::bind(("0.0.0.0", 0)).ok();
        let mut lan = sock.local_addr().map_err(|e| e.to_string())?;
        if let Some(s) = probe {
            if s.connect(("8.8.8.8", 80)).is_ok() {
                if let Ok(a) = s.local_addr() {
                    lan = SocketAddr::new(a.ip(), port);
                }
            }
        }
        lan
    };
    let (public, server) = rd_net::stun::query_any(&sock)?;
    eprintln!("  STUN   : {server}");
    eprintln!("  本地   : {local}");
    eprintln!("  公网   : {public}");
    Ok((sock, public, local))
}

/// 和对端互相打洞，最多等 `timeout`。
///
/// `peer_candidates` 可以有多个（对端的公网地址、内网地址都给它），
/// 哪个先通就用哪个——同局域网时会直接走内网地址。
pub fn punch(
    sock: &UdpSocket,
    peer_candidates: &[SocketAddr],
    timeout: Duration,
) -> Result<PunchResult, String> {
    if peer_candidates.is_empty() {
        return Err("没有对端候选地址".into());
    }
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| e.to_string())?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 64];
    let mut last_send = Instant::now() - Duration::from_secs(1);

    while Instant::now() < deadline {
        // 每 150ms 向所有候选发一次探测包
        if last_send.elapsed() > Duration::from_millis(150) {
            for p in peer_candidates {
                let _ = sock.send_to(PROBE, p);
            }
            last_send = Instant::now();
        }

        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if n >= 4 && &buf[..4] == b"RDPN" {
                    // 收到对方探测：先回一个（帮对方确认），然后立刻算成功。
                    // 不能要求"再收一次确认"——先成功的一方会退出、关掉 socket，
                    // 另一方就永远收不到了。
                    let _ = sock.send_to(b"RDPNOK", from);
                    return Ok(PunchResult { peer: from });
                }
            }
            Err(_) => {}
        }
    }
    Err("超时：没收到对方的探测包（可能双方都是对称型 NAT）".into())
}

/// 打洞用的收发通道（已绑定同一端口的 socket）
pub trait PunchIo {
    fn punch_send(&self, data: &[u8], to: SocketAddr);
    fn punch_recv(&mut self, timeout_ms: u64) -> Option<(Vec<u8>, SocketAddr)>;
}

impl PunchIo for rd_net::UdpSender {
    fn punch_send(&self, data: &[u8], to: SocketAddr) {
        let _ = self.send_raw_to(data, to);
    }
    fn punch_recv(&mut self, timeout_ms: u64) -> Option<(Vec<u8>, SocketAddr)> {
        self.recv_raw_from(timeout_ms)
    }
}

impl PunchIo for rd_net::UdpReceiver {
    fn punch_send(&self, data: &[u8], to: SocketAddr) {
        let _ = self.send_raw_to(data, to);
    }
    fn punch_recv(&mut self, timeout_ms: u64) -> Option<(Vec<u8>, SocketAddr)> {
        self.recv_raw(timeout_ms)
    }
}

/// 在已绑定的 socket 上打洞：成功后可直接用它握手/推流，NAT 映射不会失效
pub fn punch_io(
    io: &mut dyn PunchIo,
    peer_candidates: &[SocketAddr],
    timeout: Duration,
) -> Result<SocketAddr, String> {
    if peer_candidates.is_empty() {
        return Err("没有对端候选地址".into());
    }
    let deadline = Instant::now() + timeout;
    let mut last_send = Instant::now() - Duration::from_secs(1);
    while Instant::now() < deadline {
        if last_send.elapsed() > Duration::from_millis(150) {
            for p in peer_candidates {
                io.punch_send(PROBE, *p);
            }
            last_send = Instant::now();
        }
        let Some((pkt, from)) = io.punch_recv(60) else {
            continue;
        };
        if pkt.len() >= 4 && &pkt[..4] == b"RDPN" {
            io.punch_send(b"RDPNOK", from);
            return Ok(from);
        }
    }
    Err("超时：没收到对方的探测包（可能双方都是对称型 NAT）".into())
}

/// 解析命令行里的候选地址，支持 "ip:port,ip:port"
pub fn parse_candidates(s: &str) -> Vec<SocketAddr> {
    s.split(',')
        .filter_map(|x| x.trim().parse::<SocketAddr>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_between_two_local_sockets() {
        let mut a = rd_net::UdpReceiver::bind(0).unwrap();
        let mut b = rd_net::UdpReceiver::bind(0).unwrap();
        // 双栈 socket 的 local_addr 是 [::]，要换成回环地址才能打洞
        let a_addr: SocketAddr = format!("127.0.0.1:{}", a.local_addr().unwrap().port())
            .parse()
            .unwrap();
        let b_addr: SocketAddr = format!("127.0.0.1:{}", b.local_addr().unwrap().port())
            .parse()
            .unwrap();

        let worker = std::thread::spawn(move || {
            punch_io(&mut b, &[a_addr], Duration::from_secs(3))
        });
        let got = punch_io(&mut a, &[b_addr], Duration::from_secs(3));
        assert_eq!(got.unwrap().port(), b_addr.port());
        assert!(worker.join().unwrap().is_ok());
    }

    #[test]
    fn empty_candidates_is_an_error() {
        let mut a = rd_net::UdpReceiver::bind(0).unwrap();
        assert!(punch_io(&mut a, &[], Duration::from_millis(50)).is_err());
    }
}