//! 最小 MQTT 3.1.1 客户端（#15）：用 retained 主题做「码 → 地址」公告。
//!
//! 主题 `remodedesk/<九位码>`，载荷 `地址:端口`。公共 broker 与自建都用同一套。
//! 不做 QoS>0、不做 TLS、不做断线重连——公告与解析都是一次性小动作。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const TOPIC_PREFIX: &str = "remodedesk/";

/// 默认公共 broker（可用 RD_MQTT_BROKER 覆盖）
pub const DEFAULT_BROKER: &str = "broker.emqx.io:1883";
pub const BROKER_ENV: &str = "RD_MQTT_BROKER";

pub fn broker() -> String {
    std::env::var(BROKER_ENV).unwrap_or_else(|_| DEFAULT_BROKER.to_string())
}

fn put_len(out: &mut Vec<u8>, mut len: usize) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// CONNECT 报文
pub fn connect_packet(client_id: &str, keepalive: u16) -> Vec<u8> {
    let mut body = Vec::new();
    put_str(&mut body, "MQTT");
    body.push(4); // 3.1.1
    body.push(0x02); // clean session
    body.extend_from_slice(&keepalive.to_be_bytes());
    put_str(&mut body, client_id);
    let mut pkt = vec![0x10];
    put_len(&mut pkt, body.len());
    pkt.extend_from_slice(&body);
    pkt
}

/// PUBLISH（retain=1, QoS0）
pub fn publish_packet(topic: &str, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    put_str(&mut body, topic);
    body.extend_from_slice(payload);
    let mut pkt = vec![0x31];
    put_len(&mut pkt, body.len());
    pkt.extend_from_slice(&body);
    pkt
}

/// SUBSCRIBE（QoS0）
pub fn subscribe_packet(topic: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0, 1]); // packet id = 1
    put_str(&mut body, topic);
    body.push(0); // QoS0
    let mut pkt = vec![0x82];
    put_len(&mut pkt, body.len());
    pkt.extend_from_slice(&body);
    pkt
}

/// 从字节流里解析一个完整报文：返回 (类型标志, 剩余负载, 用掉的字节数)
pub fn parse_packet(buf: &[u8]) -> Option<(u8, &[u8], usize)> {
    if buf.len() < 2 {
        return None;
    }
    let head = buf[0];
    let mut len = 0usize;
    let mut mult = 1usize;
    let mut i = 1;
    loop {
        let b = *buf.get(i)?;
        len += (b as usize & 0x7f) * mult;
        i += 1;
        if b & 0x80 == 0 {
            break;
        }
        mult *= 128;
        if mult > 128 * 128 * 128 {
            return None;
        }
    }
    if buf.len() < i + len {
        return None;
    }
    Some((head, &buf[i..i + len], i + len))
}

/// 从 PUBLISH 报文里取出 (topic, payload)
pub fn parse_publish(flags: u8, body: &[u8]) -> Option<(String, Vec<u8>)> {
    if flags & 0xF0 != 0x30 || body.len() < 2 {
        return None;
    }
    let tlen = u16::from_be_bytes([body[0], body[1]]) as usize;
    if body.len() < 2 + tlen {
        return None;
    }
    let topic = String::from_utf8_lossy(&body[2..2 + tlen]).to_string();
    let qos = (flags >> 1) & 0x03;
    let mut off = 2 + tlen;
    if qos > 0 {
        off += 2; // packet id
    }
    if body.len() < off {
        return None;
    }
    Some((topic, body[off..].to_vec()))
}

fn open(broker: &str, timeout: Duration) -> Result<TcpStream, String> {
    let addr: SocketAddr = broker
        .to_socket_addrs()
        .map_err(|e| format!("解析 broker 失败: {e}"))?
        .next()
        .ok_or("broker 没有可用地址")?;
    let s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("连接 broker 失败: {e}"))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    Ok(s)
}

fn read_some(s: &mut TcpStream, buf: &mut Vec<u8>) -> Result<(), String> {
    let mut tmp = [0u8; 512];
    let n = s.read(&mut tmp).map_err(|e| format!("读取失败: {e}"))?;
    if n == 0 {
        return Err("broker 关闭了连接".into());
    }
    buf.extend_from_slice(&tmp[..n]);
    Ok(())
}

fn handshake(s: &mut TcpStream, client_id: &str) -> Result<(), String> {
    s.write_all(&connect_packet(client_id, 30))
        .map_err(|e| format!("发送 CONNECT 失败: {e}"))?;
    let mut buf = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some((head, body, _)) = parse_packet(&buf) {
            if head & 0xF0 != 0x20 {
                return Err("broker 没有回 CONNACK".into());
            }
            if body.len() >= 2 && body[1] != 0 {
                return Err(format!("broker 拒绝连接，返回码 {}", body[1]));
            }
            return Ok(());
        }
        read_some(s, &mut buf)?;
    }
    Err("等待 CONNACK 超时".into())
}

/// 发布一条 retained 公告
pub fn announce(code: &str, addr: &str) -> Result<(), String> {
    announce_to(&broker(), code, addr)
}

/// 同 [`announce`]，但指定 broker（测试与多 broker 场景用）
pub fn announce_to(broker: &str, code: &str, addr: &str) -> Result<(), String> {
    let mut s = open(broker, Duration::from_secs(5))?;
    handshake(&mut s, &format!("rd-pub-{}", std::process::id()))?;
    let topic = format!("{TOPIC_PREFIX}{code}");
    s.write_all(&publish_packet(&topic, addr.as_bytes()))
        .map_err(|e| format!("发送 PUBLISH 失败: {e}"))?;
    s.flush().ok();
    // 给 broker 一点时间落盘再断开
    std::thread::sleep(Duration::from_millis(150));
    Ok(())
}

/// 订阅并等待第一条公告，返回地址
pub fn resolve(code: &str, timeout: Duration) -> Result<String, String> {
    resolve_from(&broker(), code, timeout)
}

/// 同 [`resolve`]，但指定 broker
pub fn resolve_from(broker: &str, code: &str, timeout: Duration) -> Result<String, String> {
    let mut s = open(broker, timeout)?;
    handshake(&mut s, &format!("rd-sub-{}", std::process::id()))?;
    let topic = format!("{TOPIC_PREFIX}{code}");
    s.write_all(&subscribe_packet(&topic))
        .map_err(|e| format!("发送 SUBSCRIBE 失败: {e}"))?;

    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    while Instant::now() < deadline {
        let parsed = parse_packet(&buf).map(|(h, b, u)| (h, b.to_vec(), u));
        match parsed {
            Some((head, body, used)) => {
                buf.drain(..used);
                match head & 0xF0 {
                    0x90 => continue, // SUBACK
                    0x30 => {
                        if let Some((t, payload)) = parse_publish(head, &body) {
                            if t == topic {
                                return String::from_utf8(payload)
                                    .map_err(|_| "公告内容不是文本".to_string());
                            }
                        }
                    }
                    _ => continue,
                }
            }
            None => {
                if buf.len() > 64 * 1024 {
                    return Err("broker 响应过大".into());
                }
                read_some(&mut s, &mut buf)?;
            }
        }
    }
    Err("没有收到公告（对方可能不在线）".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_packet_shape() {
        let p = connect_packet("rd-test", 30);
        assert_eq!(p[0], 0x10);
        let (head, body, used) = parse_packet(&p).unwrap();
        assert_eq!(head, 0x10);
        assert_eq!(used, p.len());
        assert_eq!(&body[..7], b"\x00\x04MQTT\x04".as_slice());
    }

    #[test]
    fn publish_roundtrip() {
        let p = publish_packet("remodedesk/123456782", b"1.2.3.4:9000");
        let (head, body, _) = parse_packet(&p).unwrap();
        assert_eq!(head & 0xF1, 0x31, "retain 位必须置位");
        let (topic, payload) = parse_publish(head, body).unwrap();
        assert_eq!(topic, "remodedesk/123456782");
        assert_eq!(payload, b"1.2.3.4:9000");
    }

    #[test]
    fn long_remaining_length_is_varint() {
        let big = vec![0u8; 300];
        let p = publish_packet("t", &big);
        let (_, body, used) = parse_packet(&p).unwrap();
        assert_eq!(used, p.len());
        assert_eq!(body.len(), 2 + 1 + 300);
    }

    #[test]
    fn incomplete_packet_is_none() {
        let p = publish_packet("t", b"x");
        assert!(parse_packet(&p[..p.len() - 1]).is_none());
        assert!(parse_packet(&[]).is_none());
    }

    #[test]
    fn subscribe_packet_shape() {
        let p = subscribe_packet("remodedesk/123456782");
        assert_eq!(p[0], 0x82);
        let (_, body, _) = parse_packet(&p).unwrap();
        assert_eq!(&body[..2], &[0, 1]);
    }

    /// 够用的假 broker：CONNECT → CONNACK，SUBSCRIBE → SUBACK + 保留消息，PUBLISH → 存下来
    fn spawn_stub_broker() -> (
        SocketAddr,
        std::sync::Arc<std::sync::Mutex<Vec<(String, Vec<u8>)>>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let retained: Arc<Mutex<Vec<(String, Vec<u8>)>>> = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::clone(&retained);
        let handle = std::thread::spawn(move || {
            // 测试里只会有两个连接：发布一次、订阅一次
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept() else {
                    return;
                };
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    if let Some((head, body, used)) = parse_packet(&buf) {
                        let body = body.to_vec();
                        buf.drain(..used);
                        match head & 0xF0 {
                            0x10 => {
                                let _ = s.write_all(&[0x20, 0x02, 0x00, 0x00]);
                            }
                            0x80 => {
                                let mut suback = vec![0x90, 0x03];
                                suback.extend_from_slice(&body[..2.min(body.len())]);
                                suback.push(0x00);
                                let _ = s.write_all(&suback);
                                if let Some((t, p)) = store.lock().unwrap().last() {
                                    let _ = s.write_all(&publish_packet(t, p));
                                }
                            }
                            0x30 => {
                                if let Some((t, p)) = parse_publish(head, &body) {
                                    store.lock().unwrap().push((t, p));
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }
                    match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
            }
        });
        (addr, retained, handle)
    }

    #[test]
    fn announce_then_resolve_through_stub_broker() {
        let (addr, retained, handle) = spawn_stub_broker();
        let broker = addr.to_string();

        announce_to(&broker, "123456782", "203.0.113.7:9000").unwrap();
        let got = resolve_from(&broker, "123456782", Duration::from_secs(3)).unwrap();
        assert_eq!(got, "203.0.113.7:9000");

        handle.join().unwrap();
        let seen = retained.lock().unwrap();
        assert!(
            seen.iter().any(|(t, p)| t == "remodedesk/123456782"
                && p.as_slice() == b"203.0.113.7:9000"),
            "公告必须发到 retained 主题上"
        );
    }
}
