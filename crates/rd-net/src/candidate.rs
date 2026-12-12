//! 候选地址竞速（#42）。
//!
//! 拿到多个候选时不按顺序死等，而是同时发探测，第一个回包的胜出。
//! 这样 IPv6 被防火墙挡住时不会白等到超时，IPv6 可用时又能自然胜出。

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// 探测包
pub const PROBE: &[u8] = b"RDPB";
/// 探测应答
pub const PROBE_ACK: &[u8] = b"RDPA";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub addr: SocketAddr,
    /// IPv6 成功次数
    pub v6_ok: u32,
    /// IPv6 连续失败次数
    pub v6_fail: u32,
    /// 最近一次 RTT（毫秒）
    pub rtt_ms: u32,
}

impl Candidate {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            v6_ok: 0,
            v6_fail: 0,
            rtt_ms: 0,
        }
    }

    pub fn is_ipv6(&self) -> bool {
        self.addr.is_ipv6()
    }

    /// 排序键：越小越优先。连续 3 次 IPv6 失败只降权，不永久禁用
    pub fn priority(&self) -> i64 {
        let mut p = 0i64;
        if self.rtt_ms > 0 {
            p += self.rtt_ms as i64;
        } else {
            p += 200;
        }
        if self.v6_ok > 0 {
            p -= 50 * self.v6_ok.min(5) as i64;
        }
        if self.is_ipv6() && self.v6_fail >= 3 {
            p += 500;
        }
        p
    }
}

/// 收到的应答
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raced {
    pub addr: SocketAddr,
    pub rtt_ms: u32,
}

/// 同时向所有候选发探测，第一个回包的胜出；`budget` 内没有回包则返回 None
pub fn race(sock: &UdpSocket, cands: &[Candidate], budget: Duration) -> Option<Raced> {
    if cands.is_empty() {
        return None;
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(20)));
    let deadline = Instant::now() + budget;
    let mut sent_at: Vec<Option<Instant>> = vec![None; cands.len()];

    while Instant::now() < deadline {
        // 每 100ms 向所有候选重发一次
        for (i, c) in cands.iter().enumerate() {
            let resend = match sent_at[i] {
                None => true,
                Some(t) => t.elapsed() >= Duration::from_millis(100),
            };
            if resend {
                if sock.send_to(PROBE, c.addr).is_ok() {
                    sent_at[i] = Some(Instant::now());
                }
            }
        }
        let mut buf = [0u8; 32];
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if n < PROBE_ACK.len() || &buf[..PROBE_ACK.len()] != PROBE_ACK {
                    continue;
                }
                let rtt = cands
                    .iter()
                    .position(|c| c.addr == from)
                    .and_then(|i| sent_at[i])
                    .map(|t| t.elapsed().as_millis() as u32)
                    .unwrap_or(0);
                return Some(Raced {
                    addr: from,
                    rtt_ms: rtt,
                });
            }
            Err(_) => continue,
        }
    }
    None
}

/// 应答端逻辑：收到 RDPB 就回 RDPA（测试与 LAN 对端共用）
pub fn answer_probe(buf: &[u8]) -> Option<&'static [u8]> {
    if buf.len() >= PROBE.len() && &buf[..PROBE.len()] == PROBE {
        Some(PROBE_ACK)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_socket() -> UdpSocket {
        UdpSocket::bind(("127.0.0.1", 0)).unwrap()
    }

    /// 起一个只会应答探测的假对端；返回它的地址
    fn spawn_responder() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let sock = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let addr = sock.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, from) = sock.recv_from(&mut buf).unwrap();
            if let Some(ack) = answer_probe(&buf[..n]) {
                sock.send_to(ack, from).unwrap();
            }
        });
        (addr, h)
    }

    #[test]
    fn ipv6_first_but_blocked_falls_back_to_ipv4() {
        // 第一个候选是无人应答的地址（模拟 IPv6 被防火墙挡），第二个正常
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let (alive, worker) = spawn_responder();
        let cands = vec![Candidate::new(dead), Candidate::new(alive)];
        let sock = local_socket();
        let won = race(&sock, &cands, Duration::from_millis(600)).expect("应有胜出");
        worker.join().unwrap();
        assert_eq!(won.addr, alive, "第一个回包的胜出，不能死等死地址");
    }

    #[test]
    fn no_candidates_or_no_answer_is_none() {
        let sock = local_socket();
        assert!(race(&sock, &[], Duration::from_millis(50)).is_none());
        let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let cands = vec![Candidate::new(dead)];
        assert!(race(&sock, &cands, Duration::from_millis(200)).is_none());
    }

    #[test]
    fn v6_failures_lower_priority_without_banning() {
        let v6: SocketAddr = "[::1]:9000".parse().unwrap();
        let mut c = Candidate::new(v6);
        let base = c.priority();
        c.v6_fail = 3;
        assert!(c.priority() > base, "连续失败应降权");
        c.v6_ok = 5;
        c.v6_fail = 0;
        assert!(c.priority() < base, "成功历史应提权");
    }

    #[test]
    fn probe_answer_matches_only_probe() {
        assert_eq!(answer_probe(PROBE), Some(PROBE_ACK));
        assert!(answer_probe(b"RDPG").is_none());
        assert!(answer_probe(b"").is_none());
    }
}
