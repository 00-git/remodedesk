//! 极简 STUN 客户端（RFC 5389 的 Binding 请求）。
//!
//! 用途：问公共 STUN 服务器"我在你看来是什么地址"，拿到 NAT 后的公网 IP:端口。
//! 双方各自拿到这个地址、互相交换，然后同时向对方发包，就能在多数 NAT 上打洞。
//!
//! 支持 IPv4 与 IPv6 的 XOR-MAPPED-ADDRESS（按 socket 的地址族选服务器）；
//! 不做鉴权（公共服务器不需要）。

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

const MAGIC: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const ATTR_XOR_MAPPED: u16 = 0x0020;
const ATTR_MAPPED: u16 = 0x0001;

/// 默认公共 STUN 服务器（按顺序尝试）
pub const DEFAULT_SERVERS: &[&str] = &[
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun.nextcloud.com:3478",
];

/// 在指定 socket 上询问 STUN 服务器，返回本机的公网映射地址。
///
/// 复用同一个 socket 是刻意的：打洞时必须用同一个本地端口，
/// NAT 才会把外部的回包送回来。
pub fn query_on(sock: &UdpSocket, server: &str) -> Result<SocketAddr, String> {
    // 服务器地址必须和 socket 同族：绑 0.0.0.0 的 socket 往 IPv6 地址发会报 10047
    let want_v4 = sock.local_addr().map(|a| a.is_ipv4()).unwrap_or(true);
    let server_addr: SocketAddr = std::net::ToSocketAddrs::to_socket_addrs(server)
        .map_err(|e| format!("解析 {server} 失败: {e}"))?
        .find(|a| a.is_ipv4() == want_v4)
        .ok_or_else(|| {
            format!(
                "STUN 服务器没有 {} 地址",
                if want_v4 { "IPv4" } else { "IPv6" }
            )
        })?;

    // 12 字节事务 ID，随便取，但要能区分回来的包
    let txid: [u8; 12] = *b"rd-stun-req!";
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    req[2..4].copy_from_slice(&0u16.to_be_bytes()); // 无属性
    req[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    req[8..20].copy_from_slice(&txid);

    sock.send_to(&req, server_addr)
        .map_err(|e| format!("发送 STUN 请求失败: {e}"))?;

    let old_timeout = sock.read_timeout().ok().flatten();
    sock.set_read_timeout(Some(Duration::from_millis(800)))
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 512];
    let result = loop {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from != server_addr || n < 20 {
                    continue;
                }
                if let Some(addr) = parse_response(&buf[..n], &txid) {
                    break Ok(addr);
                }
            }
            Err(e) => break Err(format!("STUN 无响应: {e}")),
        }
    };

    let _ = sock.set_read_timeout(old_timeout);
    result
}

/// 依次尝试默认服务器，第一个成功就返回。
pub fn query_any(sock: &UdpSocket) -> Result<(SocketAddr, &'static str), String> {
    let mut last = String::from("没有可用的 STUN 服务器");
    for s in DEFAULT_SERVERS {
        match query_on(sock, s) {
            Ok(a) => return Ok((a, s)),
            Err(e) => last = format!("{s}: {e}"),
        }
    }
    Err(last)
}

fn parse_response(buf: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    let ty = u16::from_be_bytes([buf[0], buf[1]]);
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if ty != BINDING_RESPONSE {
        return None;
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != MAGIC || &buf[8..20] != txid {
        return None;
    }
    let end = (20 + len).min(buf.len());
    let mut i = 20;
    while i + 4 <= end {
        let at = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let al = u16::from_be_bytes([buf[i + 2], buf[i + 3]]) as usize;
        let body = &buf[i + 4..(i + 4 + al).min(end)];
        if at == ATTR_XOR_MAPPED && body.len() >= 8 {
            match body[1] {
                0x01 => {
                    let port = u16::from_be_bytes([body[2], body[3]]) ^ ((MAGIC >> 16) as u16);
                    let ip = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) ^ MAGIC;
                    return Some(SocketAddr::from((Ipv4Addr::from(ip), port)));
                }
                0x02 if body.len() >= 20 => {
                    // IPv6 的 XOR 键是 MAGIC + 12 字节事务 ID 拼成的 16 字节
                    let port = u16::from_be_bytes([body[2], body[3]]) ^ ((MAGIC >> 16) as u16);
                    let mut key = [0u8; 16];
                    key[..4].copy_from_slice(&MAGIC.to_be_bytes());
                    key[4..].copy_from_slice(txid);
                    let mut ip = [0u8; 16];
                    for i in 0..16 {
                        ip[i] = body[4 + i] ^ key[i];
                    }
                    return Some(SocketAddr::from((Ipv6Addr::from(ip), port)));
                }
                _ => return None,
            }
        }
        if at == ATTR_MAPPED && body.len() >= 8 {
            let port = u16::from_be_bytes([body[2], body[3]]);
            let ip = std::net::Ipv4Addr::new(body[4], body[5], body[6], body[7]);
            return Some(SocketAddr::from((ip, port)));
        }
        i += 4 + al;
        // 属性按 4 字节对齐
        i = (i + 3) & !3;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一个只带 XOR-MAPPED-ADDRESS 的 Binding 响应
    fn response(txid: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
        let mut value = Vec::new();
        value.push(0); // 保留
        match mapped {
            SocketAddr::V4(v4) => {
                value.push(0x01);
                value.extend_from_slice(&(v4.port() ^ ((MAGIC >> 16) as u16)).to_be_bytes());
                value.extend_from_slice(&(u32::from(*v4.ip()) ^ MAGIC).to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                value.push(0x02);
                value.extend_from_slice(&(v6.port() ^ ((MAGIC >> 16) as u16)).to_be_bytes());
                let mut key = [0u8; 16];
                key[..4].copy_from_slice(&MAGIC.to_be_bytes());
                key[4..].copy_from_slice(txid);
                for (i, b) in v6.ip().octets().iter().enumerate() {
                    value.push(b ^ key[i]);
                }
            }
        }

        let mut buf = Vec::new();
        buf.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
        buf.extend_from_slice(&((4 + value.len()) as u16).to_be_bytes());
        buf.extend_from_slice(&MAGIC.to_be_bytes());
        buf.extend_from_slice(txid);
        buf.extend_from_slice(&ATTR_XOR_MAPPED.to_be_bytes());
        buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
        buf.extend_from_slice(&value);
        buf
    }

    const TXID: [u8; 12] = *b"rd-stun-req!";

    #[test]
    fn parses_ipv4_xor_mapped() {
        let want: SocketAddr = "203.0.113.7:41234".parse().unwrap();
        assert_eq!(parse_response(&response(&TXID, want), &TXID), Some(want));
    }

    #[test]
    fn parses_ipv6_xor_mapped() {
        let want: SocketAddr = "[2408:8207:1234:5678::abcd]:41234".parse().unwrap();
        assert_eq!(parse_response(&response(&TXID, want), &TXID), Some(want));
    }

    #[test]
    fn rejects_foreign_transaction() {
        let other = *b"rd-stun-XXX!";
        let want: SocketAddr = "203.0.113.7:41234".parse().unwrap();
        assert_eq!(parse_response(&response(&other, want), &TXID), None);
    }
}

