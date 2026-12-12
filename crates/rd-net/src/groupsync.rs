//! 群组设备列表同步（#12）：局域网内用群组密钥加密后互相交换。
//!
//! 报文：`RDSQ <hex 请求随机数>` / `RDSL <hex 密文>`，密文里是 devices.txt 文本。
//! 只有同一把群组密钥的设备能解开并合并。

use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use rd_core::devices::DeviceList;
use rd_core::group::GroupKey;

pub const SYNC_PORT: u16 = 9010;
pub const SYNC_PORT_ENV: &str = "RD_SYNC_PORT";
const MAX_PACKET: usize = 64 * 1024;

pub fn port() -> u16 {
    std::env::var(SYNC_PORT_ENV)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(SYNC_PORT)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// 被控端的同步应答逻辑：解开请求里的密钥并回加密的设备表
pub fn handle_request(key: &GroupKey, list: &DeviceList, buf: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut it = text.split_whitespace();
    if it.next()? != "RDSQ" {
        return None;
    }
    // 请求里带一段由群组密钥加密的探测串，密钥不对就不应答
    let probe = unhex(it.next()?)?;
    let ok = key.open(&probe)?;
    if ok != b"remodedesk-sync" {
        return None;
    }
    let ct = key.seal(list.to_text().as_bytes());
    Some(format!("RDSL {}", hex(&ct)).into_bytes())
}

pub fn encode_request(key: &GroupKey) -> Vec<u8> {
    format!("RDSQ {}", hex(&key.seal(b"remodedesk-sync"))).into_bytes()
}

pub fn parse_response(key: &GroupKey, buf: &[u8]) -> Option<DeviceList> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut it = text.split_whitespace();
    if it.next()? != "RDSL" {
        return None;
    }
    let ct = unhex(it.next()?)?;
    let plain = key.open(&ct)?;
    let s = String::from_utf8(plain).ok()?;
    let list = DeviceList::parse(&s);
    if list.is_empty() {
        None
    } else {
        Some(list)
    }
}

/// 后台应答线程
pub fn spawn_responder(key: GroupKey, list: DeviceList) -> Option<std::thread::JoinHandle<()>> {
    let sock = UdpSocket::bind(("0.0.0.0", port())).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    Some(std::thread::spawn(move || {
        let mut buf = vec![0u8; MAX_PACKET];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if let Some(reply) = handle_request(&key, &list, &buf[..n]) {
                let _ = sock.send_to(&reply, from);
            }
        }
    }))
}

/// 把请求广播出去并收集所有应答的设备表
pub fn pull(key: &GroupKey, budget: Duration) -> Vec<(SocketAddr, DeviceList)> {
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", 0)) else {
        return Vec::new();
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let pkt = encode_request(key);
    let target = SocketAddr::from(([255, 255, 255, 255], port()));
    let deadline = Instant::now() + budget;
    let mut next = Instant::now();
    let mut out = Vec::new();
    let mut buf = vec![0u8; MAX_PACKET];
    while Instant::now() < deadline {
        if Instant::now() >= next {
            let _ = sock.send_to(&pkt, target);
            let _ = sock.send_to(&pkt, SocketAddr::from(([127, 0, 0, 1], port())));
            next = Instant::now() + Duration::from_millis(300);
        }
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if let Some(list) = parse_response(key, &buf[..n]) {
            out.push((from, list));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> GroupKey {
        GroupKey::from_hex(&"11".repeat(32)).unwrap()
    }

    fn list() -> DeviceList {
        let mut l = DeviceList::new();
        l.touch("123456782", "192.168.1.10:9000", "办公室", 100);
        l
    }

    #[test]
    fn request_signals_same_key() {
        let req = encode_request(&key());
        assert!(handle_request(&key(), &list(), &req).is_some());
    }

    #[test]
    fn other_key_is_ignored() {
        let other = GroupKey::from_hex(&"22".repeat(32)).unwrap();
        let req = encode_request(&other);
        assert!(handle_request(&key(), &list(), &req).is_none());
    }

    #[test]
    fn response_roundtrip_merges() {
        let reply = handle_request(&key(), &list(), &encode_request(&key())).unwrap();
        let got = parse_response(&key(), &reply).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got.find("123456782").unwrap().name, "办公室");
    }

    #[test]
    fn garbage_is_ignored() {
        assert!(parse_response(&key(), b"hello").is_none());
        assert!(handle_request(&key(), &list(), b"RDSQ zz").is_none());
    }
}
