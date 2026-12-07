//! 极简 STUN 客户端（RFC 5389 的 Binding 请求）。
//!
//! 用途：问公共 STUN 服务器"我在你看来是什么地址"，拿到 NAT 后的公网 IP:端口。
//! 双方各自拿到这个地址、互相交换，然后同时向对方发包，就能在多数 NAT 上打洞。
//!
//! 只支持 IPv4 的 XOR-MAPPED-ADDRESS，够用；不做鉴权（公共服务器不需要）。

use std::net::{SocketAddr, UdpSocket};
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
    // 必须选 IPv4：我们的 socket 绑的是 0.0.0.0，往 IPv6 地址发会报 10047
    let server_addr: SocketAddr = std::net::ToSocketAddrs::to_socket_addrs(server)
        .map_err(|e| format!("解析 {server} 失败: {e}"))?
        .find(|a| a.is_ipv4())
        .ok_or("STUN 服务器没有 IPv4 地址")?;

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
            let family = body[1];
            if family != 0x01 {
                return None; // 只处理 IPv4
            }
            let port = u16::from_be_bytes([body[2], body[3]]) ^ ((MAGIC >> 16) as u16);
            let ip = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) ^ MAGIC;
            let addr = std::net::Ipv4Addr::from(ip);
            return Some(SocketAddr::from((addr, port)));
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

use std::net::ToSocketAddrs;
