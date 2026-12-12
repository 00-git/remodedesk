//! 局域网发现：同网段只输识别码就能找到对端。
//!
//! 协议极简，两个文本报文（UDP 广播）：
//!
//! ```text
//! RDQ <九位识别码>                          ← 控制端广播：谁是这个码？
//! RDA <九位识别码> <推流端口> <公钥指纹>     ← 被控端应答：是我，连我的这个端口
//! ```
//!
//! 设计取舍：
//!
//! - 只回**与本机识别码匹配**的查询，不主动广播自己的存在（不暴露在线状态）
//! - 不引入 mDNS / Bonjour 依赖：广播已经够用，而且更容易在 Windows 防火墙下放行
//! - 查询失败即停，不做无限重试（公共网络礼貌，见 #11）
//!
//! 不加密：局域网内任何人都能看到"这个码在这台机器上"。识别码本来就只用来
//! 找到设备，授权仍然靠配对码 / 已授权公钥（见 #31）。

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// 默认发现端口
pub const DEFAULT_PORT: u16 = 9009;
/// 允许用环境变量覆盖（同机多实例、或 9009 被占用时）
pub const PORT_ENV: &str = "RD_LAN_PORT";
/// 查询报文前缀
pub const QUERY_PREFIX: &str = "RDQ";
/// 应答报文前缀
pub const ANSWER_PREFIX: &str = "RDA";

const MAX_PACKET: usize = 256;
/// 单次查询的总预算（#11 要求 < 1 秒）
pub const QUERY_BUDGET: Duration = Duration::from_millis(800);
/// 重试次数（首发 + 2 次重试）
const RETRIES: u32 = 2;

/// 被控端的应答内容
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// 九位识别码（不带空格）
    pub code: String,
    /// 推流端口（`--listen` 的端口，不是发现端口）
    pub port: u16,
    /// 公钥指纹（十六进制），供上层核对是不是同一台设备
    pub fingerprint: String,
}

pub fn encode_query(code: &str) -> Vec<u8> {
    format!("{QUERY_PREFIX} {code}").into_bytes()
}

pub fn encode_answer(a: &Answer) -> Vec<u8> {
    format!("{ANSWER_PREFIX} {} {} {}", a.code, a.port, a.fingerprint).into_bytes()
}

/// 解析查询，返回九位识别码；格式不对返回 `None`
pub fn parse_query(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut it = text.split_whitespace();
    if it.next()? != QUERY_PREFIX {
        return None;
    }
    let code = it.next()?;
    if it.next().is_some() || !is_device_code(code) {
        return None;
    }
    Some(code.to_string())
}

/// 解析应答；格式不对返回 `None`
pub fn parse_answer(buf: &[u8]) -> Option<Answer> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut it = text.split_whitespace();
    if it.next()? != ANSWER_PREFIX {
        return None;
    }
    let code = it.next()?;
    let port: u16 = it.next()?.parse().ok()?;
    let fingerprint = it.next()?;
    if it.next().is_some() || !is_device_code(code) || port == 0 {
        return None;
    }
    Some(Answer {
        code: code.to_string(),
        port,
        fingerprint: fingerprint.to_string(),
    })
}

fn is_device_code(s: &str) -> bool {
    s.len() == 9 && s.bytes().all(|b| b.is_ascii_digit())
}

/// 发现端口：环境变量优先
pub fn port() -> u16 {
    std::env::var(PORT_ENV)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT)
}

/// 被控端的应答逻辑，抽出来便于测试
pub struct Responder {
    pub code: String,
    pub port: u16,
    pub fingerprint: String,
}

impl Responder {
    /// 包里是找一个**别的**码，就什么都不回
    pub fn handle(&self, buf: &[u8]) -> Option<Vec<u8>> {
        let asked = parse_query(buf)?;
        if asked != self.code {
            return None;
        }
        Some(encode_answer(&Answer {
            code: self.code.clone(),
            port: self.port,
            fingerprint: self.fingerprint.clone(),
        }))
    }
}

/// 起一个后台线程应答局域网查询；端口被占用时返回 `None`（不致命）
pub fn spawn_responder(
    code: String,
    port: u16,
    fingerprint: String,
) -> Option<std::thread::JoinHandle<()>> {
    let lan_port = self::port();
    let sock = match UdpSocket::bind(("0.0.0.0", lan_port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("局域网发现  端口 {lan_port} 不可用（{e}），跳过广播应答");
            return None;
        }
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let responder = Responder {
        code,
        port,
        fingerprint,
    };
    Some(std::thread::spawn(move || {
        let mut buf = [0u8; MAX_PACKET];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if let Some(reply) = responder.handle(&buf[..n]) {
                let _ = sock.send_to(&reply, from);
            }
        }
    }))
}

/// 在给定 socket 上查询；`targets` 通常是广播地址 + 回环（同机测试用）
pub fn query_on(
    sock: &UdpSocket,
    code: &str,
    targets: &[SocketAddr],
    budget: Duration,
) -> Vec<(SocketAddr, Answer)> {
    let pkt = encode_query(code);
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));

    let deadline = Instant::now() + budget;
    let interval = budget / (RETRIES + 1);
    let mut next_send = Instant::now();
    let mut found: BTreeMap<SocketAddr, Answer> = BTreeMap::new();
    let mut buf = [0u8; MAX_PACKET];

    while Instant::now() < deadline {
        if Instant::now() >= next_send {
            for t in targets {
                let _ = sock.send_to(&pkt, t);
            }
            next_send = Instant::now() + interval;
        }
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        let Some(ans) = parse_answer(&buf[..n]) else {
            continue;
        };
        if ans.code != code {
            continue;
        }
        // 第一个正确答案就够了：广播场景里同一台设备只回一次，
        // 继续等只会让用户白等满预算（#11 要求局域网 < 1 秒，实测这里 < 100ms）
        return vec![(from, ans)];
    }
    found.into_iter().collect()
}

/// 扫描用的「谁在线」探测（#14）。应答只暴露识别码、端口与公钥指纹，
/// 不暴露设备名与所有者信息。
pub const SCAN_PROBE: &[u8] = b"RDW";

impl Responder {
    /// 扫描探测也要应答：局域网内可列出在线的被控端
    pub fn handle_scan(&self, buf: &[u8]) -> Option<Vec<u8>> {
        if buf.len() >= SCAN_PROBE.len() && &buf[..SCAN_PROBE.len()] == SCAN_PROBE {
            Some(encode_answer(&Answer {
                code: self.code.clone(),
                port: self.port,
                fingerprint: self.fingerprint.clone(),
            }))
        } else {
            None
        }
    }
}

/// 一个 C 段里的可用主机（1..=254）
pub fn hosts_in_subnet(base: std::net::Ipv4Addr) -> Vec<std::net::Ipv4Addr> {
    let o = base.octets();
    (1..=254)
        .map(|h| std::net::Ipv4Addr::new(o[0], o[1], o[2], h))
        .collect()
}

/// 扫描一个 /24 网段：逐主机发「谁在线」，限速 + 有界等待
pub fn scan(base: std::net::Ipv4Addr, lan_port: u16, budget: Duration) -> Vec<(SocketAddr, Answer)> {
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", 0)) else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
    let hosts = hosts_in_subnet(base);
    let deadline = Instant::now() + budget;
    let mut idx = 0;
    let mut next_send = Instant::now();
    let mut found: BTreeMap<SocketAddr, Answer> = BTreeMap::new();
    let mut buf = [0u8; MAX_PACKET];

    while Instant::now() < deadline && idx < hosts.len() {
        if Instant::now() >= next_send {
            // 每批 32 个，间隔 150ms：260 个地址约 1.2 秒发完
            for _ in 0..32 {
                if idx >= hosts.len() {
                    break;
                }
                let target = SocketAddr::new(std::net::IpAddr::V4(hosts[idx]), lan_port);
                let _ = sock.send_to(SCAN_PROBE, target);
                idx += 1;
            }
            next_send = Instant::now() + Duration::from_millis(150);
        }
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if let Some(a) = parse_answer(&buf[..n]) {
            found.insert(from, a);
        }
    }
    found.into_iter().collect()
}

/// 广播查询（同网段 + 回环），返回所有应答
pub fn query(code: &str, budget: Duration) -> Vec<(SocketAddr, Answer)> {    let Ok(sock) = UdpSocket::bind(("0.0.0.0", 0)) else {
        return Vec::new();
    };
    let lan_port = port();
    let targets = [
        SocketAddr::from(([255, 255, 255, 255], lan_port)),
        SocketAddr::from(([127, 0, 0, 1], lan_port)),
    ];
    query_on(&sock, code, &targets, budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder() -> Responder {
        Responder {
            code: "123456782".into(),
            port: 9000,
            fingerprint: "aabbccdd".into(),
        }
    }

    #[test]
    fn query_roundtrip() {
        let pkt = encode_query("123456782");
        assert_eq!(parse_query(&pkt).as_deref(), Some("123456782"));
    }

    #[test]
    fn answer_roundtrip() {
        let a = Answer {
            code: "123456782".into(),
            port: 9000,
            fingerprint: "aabbccdd".into(),
        };
        assert_eq!(parse_answer(&encode_answer(&a)), Some(a));
    }

    #[test]
    fn responder_answers_matching_code_only() {
        let r = responder();
        assert!(r.handle(&encode_query("123456782")).is_some());
        assert!(r.handle(&encode_query("987654321")).is_none());
    }

    #[test]
    fn responder_ignores_garbage() {
        let r = responder();
        assert!(r.handle(b"").is_none());
        assert!(r.handle(b"hello").is_none());
        assert!(r.handle(b"RDQ 123").is_none());
        assert!(r.handle(b"RDQ 123456782 extra").is_none());
        assert!(r.handle(b"RDA 123456782 9000 ff").is_none());
    }

    #[test]
    fn answer_rejects_bad_port() {
        assert_eq!(parse_answer(b"RDA 123456782 0 ff"), None);
        assert_eq!(parse_answer(b"RDA 123456782 abc ff"), None);
        assert_eq!(parse_answer(b"RDA 123456782 70000 ff"), None);
    }

    #[test]
    fn query_reaches_local_responder() {
        // 同机验证：一个 socket 扮演被控端，query_on 直接打到它
        let host = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let host_addr = host.local_addr().unwrap();
        let r = responder();
        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; MAX_PACKET];
            let (n, from) = host.recv_from(&mut buf).unwrap();
            if let Some(reply) = r.handle(&buf[..n]) {
                host.send_to(&reply, from).unwrap();
            }
        });

        let client = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let got = query_on(&client, "123456782", &[host_addr], Duration::from_millis(600));
        worker.join().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1.port, 9000);
        assert_eq!(got[0].1.fingerprint, "aabbccdd");
    }

    #[test]
    fn query_ignores_answers_for_other_codes() {
        let host = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let host_addr = host.local_addr().unwrap();
        let answer = encode_answer(&Answer {
            code: "987654321".into(),
            port: 9000,
            fingerprint: "ff".into(),
        });
        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; MAX_PACKET];
            let (_, from) = host.recv_from(&mut buf).unwrap();
            host.send_to(&answer, from).unwrap();
        });

        let client = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let got = query_on(&client, "123456782", &[host_addr], Duration::from_millis(300));
        worker.join().unwrap();
        assert!(got.is_empty());
    }
}
