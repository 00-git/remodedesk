//! 自托管信令客户端（#17）：`POST /announce` 登记端点，`GET /lookup` 查端点。
//!
//! 服务端只是「码哈希 → 端点」的小本子，不中转任何数据；这里只负责把公告发出去、
//! 把查回来的记录验一遍。地址列表由 `RD_SIGNALING_URLS`（逗号分隔）配置，
//! 默认空 = 不启用任何信令（#17 要求默认关闭，也绝不默认指向别人的节点）。
//!
//! 记录格式：
//!
//! ```text
//! h   = SHA256("remodedesk-signaling-code-v1" || 九位码) 的十六进制
//! ep  = 端点文本的十六进制
//! sig = HMAC-SHA256(SHA256("remodedesk-signaling-v1" || h), "h|ep|exp") 的十六进制
//! exp = 过期时间（秒级时间戳）
//! ```
//!
//! 签名键只由码哈希决定，所以服务端能拒掉被改坏的公告；真正的身份绑定在连接阶段的
//! 握手/密码/信任里，不靠这里。

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub const URLS_ENV: &str = "RD_SIGNALING_URLS";
pub const TOKEN_ENV: &str = "RD_SIGNALING_TOKEN";
const SIG_DOMAIN: &[u8] = b"remodedesk-signaling-v1";
/// 公告有效期：15 分钟心跳 × TTL 5 分钟 = 每台设备每天 96 次公告
pub const TTL_SECS: u64 = 300;
/// 单个地址的超时上限：任一后端不可达时立刻换下一个，不卡界面
pub const PER_TRY: Duration = Duration::from_millis(500);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in raw.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// 码哈希：服务端只知道这个，不知道九位码本身
pub fn code_hash(code: &str) -> String {
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    let mut hasher = Sha256::new();
    hasher.update(b"remodedesk-signaling-code-v1");
    hasher.update(digits.as_bytes());
    hex_encode(&hasher.finalize())
}

pub fn sign(h_hex: &str, ep_hex: &str, exp: u64) -> Option<String> {
    let h = hex_decode(h_hex)?;
    if h.len() != 32 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(SIG_DOMAIN);
    hasher.update(&h);
    let key: [u8; 32] = hasher.finalize().into();
    let mut mac = HmacSha256::new_from_slice(&key).ok()?;
    mac.update(format!("{h_hex}|{ep_hex}|{exp}").as_bytes());
    Some(hex_encode(&mac.finalize().into_bytes()))
}

fn verify(h_hex: &str, ep_hex: &str, exp: u64, sig_hex: &str) -> bool {
    match (sign(h_hex, ep_hex, exp), hex_decode(sig_hex)) {
        (Some(want), Some(got)) if got.len() == 32 => want == hex_encode(&got),
        _ => false,
    }
}

/// 配置的信令地址，按尝试顺序
pub fn urls() -> Vec<String> {
    std::env::var(URLS_ENV)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn enabled() -> bool {
    !urls().is_empty()
}

fn token() -> Option<String> {
    std::env::var(TOKEN_ENV).ok().filter(|s| !s.is_empty())
}

struct Target {
    tls: bool,
    host: String,
    port: u16,
    base: String,
}

fn parse_url(url: &str) -> Result<Target, String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("信令地址要以 http:// 或 https:// 开头：{url}"));
    };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            let port = p.parse().map_err(|_| format!("端口不合法: {p}"))?;
            (h.to_string(), port)
        }
        _ => (rest.to_string(), if tls { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(format!("信令地址缺少主机名：{url}"));
    }
    let base = host.trim_start_matches('[').trim_end_matches(']').to_string();
    Ok(Target {
        tls,
        host,
        port,
        base,
    })
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

#[cfg(windows)]
fn wrap_tls(host: &str, tcp: TcpStream) -> Result<Box<dyn ReadWrite>, String> {
    use schannel::schannel_cred::{Direction, SchannelCred};
    let cred = SchannelCred::builder()
        .acquire(Direction::Outbound)
        .map_err(|e| format!("TLS 凭据初始化失败: {e}"))?;
    let stream = schannel::tls_stream::Builder::new()
        .domain(host)
        .connect(cred, tcp)
        .map_err(|e| format!("TLS 握手失败: {e}"))?;
    Ok(Box::new(stream))
}

#[cfg(not(windows))]
fn wrap_tls(_host: &str, _tcp: TcpStream) -> Result<Box<dyn ReadWrite>, String> {
    Err("本平台不支持 HTTPS 信令，请用 http:// 或自己反代".into())
}

/// 发一个请求，返回 (状态码, 响应体)。只支持一次性的小请求/小响应。
fn request(
    url: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    per_try: Duration,
) -> Result<(u16, String), String> {
    let target = parse_url(url)?;
    let host_port = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let addrs: Vec<SocketAddr> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("解析 {host_port} 失败: {e}"))?
        .collect();
    let deadline = Instant::now() + per_try;
    let mut last_err = String::from("没有可用的地址");
    let mut tcp = None;
    for a in addrs {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&a, left.min(per_try)) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = format!("连接 {a} 失败: {e}"),
        }
    }
    let tcp = tcp.ok_or(last_err)?;

    let mut stream: Box<dyn ReadWrite> = if target.tls {
        wrap_tls(&target.base, tcp)?
    } else {
        Box::new(tcp)
    };

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: remodedesk\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(t) = token() {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送请求失败: {e}"))?;
    stream.flush().ok();

    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    // 连接预算按 per_try 算（不可达就快速降级），读响应给足 2 秒
    let read_deadline = Instant::now() + per_try.max(Duration::from_secs(2));
    while Instant::now() < read_deadline {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    break;
                }
            }
            Err(e) => {
                if buf.is_empty() {
                    return Err(format!("读取响应失败: {e}"));
                }
                break;
            }
        }
    }
    if buf.is_empty() {
        return Err("没有收到响应".into());
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "服务端响应不是 HTTP".to_string())?;
    let resp_body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, resp_body))
}

/// 从平铺的 JSON 里取字符串字段（响应体只有几个十六进制字段，不值得引入 serde）
fn json_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let start = text.find(&needle)? + needle.len();
    let rest = text[start..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].to_string())
    } else {
        let end = rest.find(|c: char| c == ',' || c == '}').unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

fn json_field_u64(text: &str, key: &str) -> Option<u64> {
    json_field(text, key)?.parse().ok()
}

/// 把「九位码 → 地址」登记到所有配置的信令服务，返回第一个成功的地址
pub fn announce(code: &str, addr: &str) -> Result<String, String> {
    let urls = urls();
    if urls.is_empty() {
        return Err(format!("没有配置信令服务（{URLS_ENV}）"));
    }
    let h = code_hash(code);
    let ep = hex_encode(addr.as_bytes());
    let exp = now() + TTL_SECS;
    let sig = sign(&h, &ep, exp).ok_or("生成签名失败")?;
    let body = format!(r#"{{"h":"{h}","ep":"{ep}","sig":"{sig}","exp":{exp}}}"#);

    let mut errors = Vec::new();
    for url in urls {
        match request(&url, "POST", "/announce", Some(&body), PER_TRY) {
            Ok((200..=299, _)) => return Ok(url),
            Ok((status, text)) => errors.push(format!("{url} → HTTP {status} {}", text.trim())),
            Err(e) => errors.push(format!("{url} → {e}")),
        }
    }
    Err(errors.join("；"))
}

/// 按顺序问每个信令服务，返回第一个验签通过且未过期的端点
pub fn lookup(code: &str, budget: Duration) -> Result<String, String> {
    let urls = urls();
    if urls.is_empty() {
        return Err(format!("没有配置信令服务（{URLS_ENV}）"));
    }
    let h = code_hash(code);
    let per_try = PER_TRY.min(budget);
    let mut errors = Vec::new();
    for url in urls {
        let path = format!("/lookup?h={h}");
        match request(&url, "GET", &path, None, per_try) {
            Ok((200..=299, text)) => match record_from_json(&h, &text) {
                Ok(addr) => return Ok(addr),
                Err(e) => errors.push(format!("{url} → {e}")),
            },
            Ok((404, _)) => errors.push(format!("{url} → 没有这个识别码的公告")),
            Ok((status, text)) => errors.push(format!("{url} → HTTP {status} {}", text.trim())),
            Err(e) => errors.push(format!("{url} → {e}")),
        }
    }
    Err(errors.join("；"))
}

/// 校验一条查询结果，返回端点文本
fn record_from_json(h_hex: &str, text: &str) -> Result<String, String> {
    let ep_hex = json_field(text, "ep").ok_or("响应缺少 ep")?;
    let sig = json_field(text, "sig").ok_or("响应缺少 sig")?;
    let exp = json_field_u64(text, "exp").ok_or("响应缺少 exp")?;
    if exp <= now() {
        return Err("公告已过期".into());
    }
    if !verify(h_hex, &ep_hex, exp, &sig) {
        return Err("公告验签不通过".into());
    }
    let raw = hex_decode(&ep_hex).ok_or("端点不是合法十六进制")?;
    String::from_utf8(raw).map_err(|_| "端点不是合法文本".to_string())
}

/// 逐个探活，用于 `rd signaling` 自检
pub fn health(url: &str, budget: Duration) -> Result<(usize, String), String> {
    let (status, text) = request(url, "GET", "/health", None, PER_TRY.min(budget))?;
    match status {
        200..=299 => {
            let records = json_field_u64(&text, "records").unwrap_or(0) as usize;
            Ok((records, text.trim().to_string()))
        }
        401 => Err("需要令牌（设置 RD_SIGNALING_TOKEN）".into()),
        other => Err(format!("HTTP {other} {}", text.trim())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_hash_is_stable_and_ignores_separators() {
        let a = code_hash("123456782");
        let b = code_hash("123 456 782");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(a, code_hash("123456783"));
    }

    #[test]
    fn signature_matches_server_scheme() {
        let h = code_hash("123456782");
        let ep = hex_encode(b"203.0.113.7:9000");
        let exp = 1_800_000_000;
        let sig = sign(&h, &ep, exp).unwrap();
        assert!(verify(&h, &ep, exp, &sig));
        assert!(!verify(&h, &ep, exp + 1, &sig));
        assert!(!verify(&h, &hex_encode(b"x"), exp, &sig));
    }

    #[test]
    fn parse_url_forms() {
        let t = parse_url("http://127.0.0.1:9000/").unwrap();
        assert_eq!((t.tls, t.base, t.port), (false, "127.0.0.1".into(), 9000));
        let t = parse_url("https://sig.example.com").unwrap();
        assert_eq!((t.tls, t.port), (true, 443));
        let t = parse_url("https://[2408::1]:8443").unwrap();
        assert_eq!((t.base.as_str(), t.port), ("2408::1", 8443));
        assert!(parse_url("sig.example.com").is_err());
    }

    #[test]
    fn record_roundtrip_and_expiry() {
        let h = code_hash("123456782");
        let ep = hex_encode(b"1.2.3.4:9000");
        let exp = now() + 60;
        let sig = sign(&h, &ep, exp).unwrap();
        let text = format!(r#"{{"ep":"{ep}","sig":"{sig}","exp":{exp},"last_seen":1}}"#);
        assert_eq!(record_from_json(&h, &text).unwrap(), "1.2.3.4:9000");

        let stale = format!(r#"{{"ep":"{ep}","sig":"{sig}","exp":{}}}"#, now() - 1);
        assert!(record_from_json(&h, &stale).is_err(), "过期公告要拒");

        let forged = format!(
            r#"{{"ep":"{}","sig":"{sig}","exp":{exp}}}"#,
            hex_encode(b"6.6.6.6:1")
        );
        assert!(record_from_json(&h, &forged).is_err(), "改端点必须验签失败");
    }
}
