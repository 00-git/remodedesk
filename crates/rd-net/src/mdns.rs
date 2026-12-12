//! 最小 mDNS（DNS-SD）发现（#10）。
//!
//! 服务名 `_remodedesk._udp.local`，标准 PTR → SRV → TXT + A 记录链。
//! 只做 IPv4 组播、只查 PTR，够自家客户端互认；不是通用 mDNS 实现。
//!
//! 与 #46 的 UDP 广播并存：广播更快，mDNS 能跨到不支持广播的网络设备。

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const MDNS_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353);
pub const SERVICE: &str = "_remodedesk._udp.local";

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub port: u16,
    pub fingerprint: String,
    pub addr: Ipv4Addr,
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// 解析域名，支持 0xC0 压缩指针
fn decode_name(buf: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut parts = Vec::new();
    let mut jumped = false;
    let mut end = i;
    let mut hops = 0;
    while i < buf.len() {
        let len = buf[i] as usize;
        if len == 0 {
            i += 1;
            if !jumped {
                end = i;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if i + 1 >= buf.len() || hops > 8 {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | buf[i + 1] as usize;
            if !jumped {
                end = i + 2;
            }
            jumped = true;
            i = ptr;
            hops += 1;
            continue;
        }
        if i + 1 + len > buf.len() {
            return None;
        }
        parts.push(String::from_utf8_lossy(&buf[i + 1..i + 1 + len]).to_string());
        i += 1 + len;
    }
    if !jumped {
        end = i;
    }
    Some((parts.join("."), end))
}

pub fn encode_query() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0u16.to_be_bytes()); // id，mDNS 用 0 也行
    v.extend_from_slice(&0u16.to_be_bytes()); // flags: 标准查询
    v.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    v.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // an/ns/ar
    v.extend_from_slice(&encode_name(SERVICE));
    v.extend_from_slice(&TYPE_PTR.to_be_bytes());
    v.extend_from_slice(&CLASS_IN.to_be_bytes());
    v
}

/// 被控端应答：PTR + SRV + TXT + A
pub fn encode_response(e: &Entry) -> Vec<u8> {
    let instance = format!("{}.{}", e.id, SERVICE);
    let mut v = Vec::new();
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&0x8400u16.to_be_bytes()); // 响应 + 权威
    v.extend_from_slice(&0u16.to_be_bytes()); // qd
    v.extend_from_slice(&4u16.to_be_bytes()); // an
    v.extend_from_slice(&[0, 0, 0, 0]);

    // PTR
    v.extend_from_slice(&encode_name(SERVICE));
    v.extend_from_slice(&TYPE_PTR.to_be_bytes());
    v.extend_from_slice(&CLASS_IN.to_be_bytes());
    v.extend_from_slice(&120u32.to_be_bytes());
    let inst = encode_name(&instance);
    v.extend_from_slice(&(inst.len() as u16).to_be_bytes());
    v.extend_from_slice(&inst);

    // SRV: priority weight port target
    v.extend_from_slice(&encode_name(&instance));
    v.extend_from_slice(&TYPE_SRV.to_be_bytes());
    v.extend_from_slice(&CLASS_IN.to_be_bytes());
    v.extend_from_slice(&120u32.to_be_bytes());
    let target = encode_name(&format!("{}.local", e.id));
    v.extend_from_slice(&(6u16 + target.len() as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&e.port.to_be_bytes());
    v.extend_from_slice(&target);

    // TXT: id=.. fp=..
    let mut data = Vec::new();
    let kv = format!("id={}", e.id);
    data.push(kv.len() as u8);
    data.extend_from_slice(kv.as_bytes());
    let fp = format!("fp={}", e.fingerprint);
    data.push(fp.len() as u8);
    data.extend_from_slice(fp.as_bytes());
    v.extend_from_slice(&encode_name(&instance));
    v.extend_from_slice(&TYPE_TXT.to_be_bytes());
    v.extend_from_slice(&CLASS_IN.to_be_bytes());
    v.extend_from_slice(&120u32.to_be_bytes());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(&data);

    // A
    v.extend_from_slice(&target);
    v.extend_from_slice(&TYPE_A.to_be_bytes());
    v.extend_from_slice(&CLASS_IN.to_be_bytes());
    v.extend_from_slice(&120u32.to_be_bytes());
    v.extend_from_slice(&4u16.to_be_bytes());
    v.extend_from_slice(&e.addr.octets());
    v
}

/// 解析应答，拼出完整条目；缺字段就跳过
pub fn parse_response(buf: &[u8]) -> Vec<Entry> {
    if buf.len() < 12 {
        return Vec::new();
    }
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        let Some((_, next)) = decode_name(buf, i) else {
            return Vec::new();
        };
        i = next + 4;
    }
    let mut port = 0u16;
    let mut id = String::new();
    let mut fp = String::new();
    let mut addr = Ipv4Addr::UNSPECIFIED;

    for _ in 0..an {
        let Some((_, next)) = decode_name(buf, i) else {
            break;
        };
        if next + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let rdlen = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let rdata = next + 10;
        if rdata + rdlen > buf.len() {
            break;
        }
        match rtype {
            TYPE_SRV if rdlen >= 6 => {
                port = u16::from_be_bytes([buf[rdata + 4], buf[rdata + 5]]);
            }
            TYPE_TXT => {
                let mut p = rdata;
                while p < rdata + rdlen {
                    let l = buf[p] as usize;
                    p += 1;
                    if p + l > rdata + rdlen {
                        break;
                    }
                    let s = String::from_utf8_lossy(&buf[p..p + l]).to_string();
                    if let Some(v) = s.strip_prefix("id=") {
                        id = v.to_string();
                    } else if let Some(v) = s.strip_prefix("fp=") {
                        fp = v.to_string();
                    }
                    p += l;
                }
            }
            TYPE_A if rdlen == 4 => {
                addr = Ipv4Addr::new(buf[rdata], buf[rdata + 1], buf[rdata + 2], buf[rdata + 3]);
            }
            _ => {}
        }
        i = rdata + rdlen;
    }

    if id.len() == 9 && port != 0 && !addr.is_unspecified() {
        vec![Entry {
            id,
            port,
            fingerprint: fp,
            addr,
        }]
    } else {
        Vec::new()
    }
}

/// 起后台应答线程（端口被占用时返回 None，不致命）
pub fn spawn_responder(entry: Entry) -> Option<std::thread::JoinHandle<()>> {
    let sock = UdpSocket::bind(("0.0.0.0", 5353)).ok()?;
    let _ = sock.join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    Some(std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf) else {
                continue;
            };
            if n >= 12 && parse_response(&buf[..n]).is_empty() && buf[2] & 0x80 == 0 {
                let reply = encode_response(&entry);
                let _ = sock.send_to(&reply, from);
            }
        }
    }))
}

/// 查询服务，返回 (来源地址, 条目)
pub fn query(budget: Duration) -> Vec<(SocketAddr, Entry)> {
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", 0)) else {
        return Vec::new();
    };
    let _ = sock.join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &Ipv4Addr::UNSPECIFIED);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let pkt = encode_query();
    let deadline = Instant::now() + budget;
    let mut next = Instant::now();
    let mut out = Vec::new();
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        if Instant::now() >= next {
            let _ = sock.send_to(&pkt, MDNS_ADDR);
            next = Instant::now() + Duration::from_millis(250);
        }
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        for e in parse_response(&buf[..n]) {
            out.push((from, e));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry() -> Entry {
        Entry {
            id: "123456782".into(),
            port: 9000,
            fingerprint: "aabbccdd".into(),
            addr: Ipv4Addr::new(192, 168, 1, 10),
        }
    }

    #[test]
    fn response_roundtrip() {
        let e = entry();
        let parsed = parse_response(&encode_response(&e));
        assert_eq!(parsed, vec![e]);
    }

    #[test]
    fn query_is_a_ptr_question() {
        let q = encode_query();
        assert_eq!(&q[4..6], &[0, 1]);
        let (name, next) = decode_name(&q, 12).unwrap();
        assert_eq!(name, SERVICE);
        assert_eq!(&q[next..next + 2], &TYPE_PTR.to_be_bytes());
    }

    #[test]
    fn garbage_is_ignored() {
        assert!(parse_response(b"").is_empty());
        assert!(parse_response(b"not dns").is_empty());
    }

    #[test]
    fn compression_pointer_decodes() {
        // 12 字节头 + "a.b" 名字 + 一个指向 12 的指针
        let mut buf = vec![0u8; 12];
        let name = encode_name("a.b");
        buf.extend_from_slice(&name);
        buf.push(0xC0);
        buf.push(12);
        let (s, _) = decode_name(&buf, 12).unwrap();
        assert_eq!(s, "a.b");
        let (s2, _) = decode_name(&buf, 12 + name.len()).unwrap();
        assert_eq!(s2, "a.b");
    }
}
