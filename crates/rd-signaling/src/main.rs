//! 单文件信令服务（#17）。
//!
//! 只做三件事：登记「码哈希 → 端点」、按哈希查询、心跳超时即视为离线。
//! 不中转画面/输入/文件，不存账号，不把明文 IP 写进日志。
//!
//! ```text
//! POST /announce   {"h","ep","sig","exp"}  → {"ok":true}
//! GET  /lookup?h=  → {"ep","sig","exp","last_seen"} / 404 {"err":"not_found"}
//! GET  /health     → {"ok":true,"records":N}
//! ```
//!
//! 载荷里的 `ep` 是端点文本的十六进制，`sig` 是
//! `HMAC-SHA256(SHA256("remodedesk-signaling-v1" || h), h|ep|exp)`，
//! 服务端能算出同样的键，所以能拒掉格式错乱或被中间件改坏的公告。
//! 真正的身份绑定在连接阶段的握手/密码/信任里——这里只是防污染。

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const SIG_DOMAIN: &[u8] = b"remodedesk-signaling-v1";
const MAX_HEAD: usize = 8 * 1024;
const MAX_BODY: usize = 2048;
const MAX_ENDPOINT: usize = 256;
const RATE_LIMIT: u32 = 120; // 每分钟每 IP 的默认配额
const RATE_WINDOW: Duration = Duration::from_secs(60);
const FLUSH_EVERY: Duration = Duration::from_secs(5);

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

fn is_hex32(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 签名键：只由码哈希决定，服务端与客户端都能算，不涉及任何秘密
fn signing_key(h_hex: &str) -> Option<[u8; 32]> {
    let h = hex_decode(h_hex)?;
    if h.len() != 32 {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(SIG_DOMAIN);
    hasher.update(&h);
    Some(hasher.finalize().into())
}

/// `HMAC(K, "h|ep|exp")`，全十六进制，避免 JSON 里出现非 ASCII
pub fn sign(h_hex: &str, ep_hex: &str, exp: u64) -> Option<String> {
    let key = signing_key(h_hex)?;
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

#[derive(Debug, Clone)]
struct Record {
    ep: String,
    sig: String,
    exp: u64,
    last_seen: u64,
}

impl Record {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "ep": self.ep,
            "sig": self.sig,
            "exp": self.exp,
            "last_seen": self.last_seen,
        })
    }
}

struct Store {
    map: HashMap<String, Record>,
    ttl_max: u64,
    dirty: bool,
    path: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Reject {
    BadHash,
    BadEndpoint,
    BadExpiry,
    BadSignature,
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Reject::BadHash => "h 必须是 32 字节的十六进制",
            Reject::BadEndpoint => "ep 必须是十六进制且不超过 256 字节",
            Reject::BadExpiry => "exp 必须是「当前时间之后、ttl 上限之内」的秒级时间戳",
            Reject::BadSignature => "签名不正确",
        };
        f.write_str(text)
    }
}

impl Store {
    fn new(ttl_max: u64, path: Option<PathBuf>) -> Self {
        Store {
            map: HashMap::new(),
            ttl_max: ttl_max.max(30),
            dirty: false,
            path,
        }
    }

    fn announce(&mut self, h: &str, ep_hex: &str, sig_hex: &str, exp: u64) -> Result<(), Reject> {
        let h = h.to_ascii_lowercase();
        if !is_hex32(&h) {
            return Err(Reject::BadHash);
        }
        let ep_bytes = hex_decode(ep_hex).ok_or(Reject::BadEndpoint)?;
        if ep_bytes.is_empty() || ep_bytes.len() > MAX_ENDPOINT {
            return Err(Reject::BadEndpoint);
        }
        // 端点必须能读成文本，否则拿着也没用；对外仍按十六进制透传
        String::from_utf8(ep_bytes).map_err(|_| Reject::BadEndpoint)?;
        let ep = ep_hex.to_ascii_lowercase();
        let t = now();
        if exp <= t || exp > t + self.ttl_max {
            return Err(Reject::BadExpiry);
        }
        if !verify(&h, &ep, exp, sig_hex) {
            return Err(Reject::BadSignature);
        }
        self.map.insert(
            h,
            Record {
                ep,
                sig: sig_hex.to_ascii_lowercase(),
                exp,
                last_seen: t,
            },
        );
        self.dirty = true;
        Ok(())
    }

    fn lookup(&mut self, h: &str) -> Option<Record> {
        let h = h.to_ascii_lowercase();
        let t = now();
        match self.map.get(&h) {
            Some(r) if r.exp > t => Some(r.clone()),
            Some(_) => {
                self.map.remove(&h);
                self.dirty = true;
                None
            }
            None => None,
        }
    }

    fn gc(&mut self) {
        let t = now();
        let before = self.map.len();
        self.map.retain(|_, r| r.exp > t);
        if self.map.len() != before {
            self.dirty = true;
        }
    }

    fn load(&mut self) {
        let Some(path) = self.path.clone() else { return };
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let t = now();
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let (Some(h), Some(ep), Some(sig), Some(exp), Some(seen)) = (
                v.get("h").and_then(|x| x.as_str()),
                v.get("ep").and_then(|x| x.as_str()),
                v.get("sig").and_then(|x| x.as_str()),
                v.get("exp").and_then(|x| x.as_u64()),
                v.get("last_seen").and_then(|x| x.as_u64()),
            ) else {
                continue;
            };
            if exp <= t || !is_hex32(h) {
                continue;
            }
            self.map.insert(
                h.to_ascii_lowercase(),
                Record {
                    ep: ep.to_string(),
                    sig: sig.to_string(),
                    exp,
                    last_seen: seen,
                },
            );
        }
    }

    fn save(&mut self) {
        if !self.dirty {
            return;
        }
        let Some(path) = self.path.clone() else {
            self.dirty = false;
            return;
        };
        self.gc();
        let mut out = String::new();
        let mut items: Vec<(&String, &Record)> = self.map.iter().collect();
        items.sort_by(|a, b| a.0.cmp(b.0));
        for (h, r) in items {
            out.push_str(
                &serde_json::json!({
                    "h": h,
                    "ep": r.ep,
                    "sig": r.sig,
                    "exp": r.exp,
                    "last_seen": r.last_seen,
                })
                .to_string(),
            );
            out.push('\n');
        }
        // 先写临时文件再改名，避免断电留下半截文件
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, out.as_bytes()).is_ok() && std::fs::rename(&tmp, &path).is_ok() {
            self.dirty = false;
        }
    }
}

struct Limiter {
    seen: HashMap<u64, (Instant, u32)>,
    limit: u32,
}

impl Limiter {
    fn new(limit: u32) -> Self {
        Limiter {
            seen: HashMap::new(),
            limit,
        }
    }

    /// 按 IP 的哈希计数——不保留原始地址，日志也写不出 IP
    fn allow(&mut self, ip_hash: u64) -> bool {
        if self.limit == 0 {
            return true; // --rate-limit 0 = 不限，压测/内网用
        }
        let now = Instant::now();
        if self.seen.len() > 50_000 {
            self.seen.retain(|_, (t, _)| now.duration_since(*t) < RATE_WINDOW);
        }
        let entry = self.seen.entry(ip_hash).or_insert((now, 0));
        if now.duration_since(entry.0) >= RATE_WINDOW {
            *entry = (now, 1);
            return true;
        }
        entry.1 += 1;
        entry.1 <= self.limit
    }
}

fn ip_hash(ip: &str) -> u64 {
    let digest = Sha256::digest(ip.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(b)
}

struct Server {
    store: Mutex<Store>,
    limiter: Mutex<Limiter>,
    token: Option<String>,
    started: Instant,
}

#[derive(Debug)]
struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn query_param(&self, name: &str) -> Option<String> {
        for pair in self.query.split('&') {
            let mut it = pair.splitn(2, '=');
            if it.next() == Some(name) {
                return Some(it.next().unwrap_or("").to_string());
            }
        }
        None
    }
}

fn parse_request(raw: &[u8], body_start: usize) -> Option<Request> {
    let head = std::str::from_utf8(&raw[..body_start]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':')?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        return None;
    }
    let start = body_start + 4;
    if raw.len() < start + len {
        return None;
    }
    Some(Request {
        method,
        path,
        query,
        headers,
        body: raw[start..start + len].to_vec(),
    })
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if buf.len() > MAX_HEAD + MAX_BODY {
            return None;
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let need = {
                let head = std::str::from_utf8(&buf[..pos]).ok()?;
                let len: usize = head
                    .split("\r\n")
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .unwrap_or(0);
                if len > MAX_BODY {
                    return None;
                }
                pos + 4 + len
            };
            if buf.len() >= need {
                return parse_request(&buf, pos);
            }
        }
        if Instant::now() > deadline {
            return None;
        }
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
}

fn respond(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn handle(mut stream: TcpStream, srv: &Arc<Server>) {
    let peer = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let Some(req) = read_request(&mut stream) else {
        respond(&mut stream, 400, "Bad Request", r#"{"err":"bad_request"}"#);
        return;
    };

    if !srv.limiter.lock().unwrap().allow(ip_hash(&peer)) {
        respond(
            &mut stream,
            429,
            "Too Many Requests",
            r#"{"err":"rate_limited"}"#,
        );
        return;
    }

    if let Some(token) = &srv.token {
        let ok = req
            .header("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|v| v.trim() == token)
            .unwrap_or(false);
        if !ok {
            respond(&mut stream, 401, "Unauthorized", r#"{"err":"unauthorized"}"#);
            return;
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            let mut store = srv.store.lock().unwrap();
            store.gc();
            let body = serde_json::json!({
                "ok": true,
                "records": store.map.len(),
                "uptime_secs": srv.started.elapsed().as_secs(),
            });
            respond(&mut stream, 200, "OK", &body.to_string());
        }
        ("POST", "/announce") => {
            let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => {
                    respond(&mut stream, 400, "Bad Request", r#"{"err":"bad_json"}"#);
                    return;
                }
            };
            let h = parsed.get("h").and_then(|v| v.as_str()).unwrap_or("");
            let ep = parsed.get("ep").and_then(|v| v.as_str()).unwrap_or("");
            let sig = parsed.get("sig").and_then(|v| v.as_str()).unwrap_or("");
            let exp = parsed.get("exp").and_then(|v| v.as_u64()).unwrap_or(0);
            let result = srv.store.lock().unwrap().announce(h, ep, sig, exp);
            match result {
                Ok(()) => respond(&mut stream, 200, "OK", r#"{"ok":true}"#),
                Err(e) => {
                    let body = serde_json::json!({ "err": "rejected", "why": e.to_string() });
                    respond(&mut stream, 400, "Bad Request", &body.to_string());
                }
            }
        }
        ("GET", "/lookup") => {
            let Some(h) = req.query_param("h") else {
                respond(&mut stream, 400, "Bad Request", r#"{"err":"missing_h"}"#);
                return;
            };
            let found = srv.store.lock().unwrap().lookup(&h);
            match found {
                Some(r) => respond(&mut stream, 200, "OK", &r.to_json().to_string()),
                None => respond(&mut stream, 404, "Not Found", r#"{"err":"not_found"}"#),
            }
        }
        _ => respond(&mut stream, 404, "Not Found", r#"{"err":"no_route"}"#),
    }
}

/// 起服务：每个连接一个线程，单核 512M 的机器上也够用
fn serve(listener: TcpListener, srv: Arc<Server>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let srv = Arc::clone(&srv);
        std::thread::spawn(move || handle(stream, &srv));
    }
}

struct Config {
    bind: String,
    port: u16,
    token: Option<String>,
    ttl_max: u64,
    rate_limit: u32,
    persist: Option<PathBuf>,
}

fn parse_args() -> Result<Config, String> {
    let mut cfg = Config {
        bind: "0.0.0.0".into(),
        port: 9000,
        token: None,
        ttl_max: 3600,
        rate_limit: RATE_LIMIT,
        persist: None,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let take = |i: usize, what: &str| -> Result<String, String> {
        args.get(i + 1)
            .cloned()
            .ok_or_else(|| format!("{what} 后面缺参数"))
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                cfg.bind = take(i, "--bind")?;
            }
            "--port" => {
                cfg.port = take(i, "--port")?
                    .parse()
                    .map_err(|_| "--port 必须是数字".to_string())?;
            }
            "--token" => {
                // 空字符串等于没设，方便 docker compose 里用占位变量
                cfg.token = take(i, "--token")?.trim().to_string().into();
                if cfg.token.as_deref() == Some("") {
                    cfg.token = None;
                }
            }
            "--ttl-max" => {
                cfg.ttl_max = take(i, "--ttl-max")?
                    .parse()
                    .map_err(|_| "--ttl-max 必须是秒数".to_string())?;
            }
            "--rate-limit" => {
                cfg.rate_limit = take(i, "--rate-limit")?
                    .parse()
                    .map_err(|_| "--rate-limit 必须是每分钟次数（0 = 不限）".to_string())?;
            }
            "--persist" => {
                cfg.persist = Some(PathBuf::from(take(i, "--persist")?));
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("不认识的参数: {other}\n\n{USAGE}")),
        }
        i += 2;
    }
    Ok(cfg)
}

const USAGE: &str = "\
rd-signaling —— 只做「码哈希 → 端点」登记与查询，不中转任何数据

用法: rd-signaling [选项]
  --bind <地址>       监听地址，默认 0.0.0.0
  --port <端口>       监听端口，默认 9000
  --token <令牌>      只接受 Authorization: Bearer <令牌>（公网务必设上）
  --ttl-max <秒>      公告最长有效期，默认 3600
  --rate-limit <次>   每个 IP 每分钟的公告/查询上限，默认 120，0 = 不限
  --persist <文件>    定期落盘（内存为主，重启后恢复未过期的记录）
  --help              显示这段说明

接口:
  POST /announce   {\"h\",\"ep\",\"sig\",\"exp\"}
  GET  /lookup?h=  → {\"ep\",\"sig\",\"exp\",\"last_seen\"}
  GET  /health     → {\"ok\":true,\"records\":N}

本服务看不到画面、不转发流量；日志里也不会出现 IP 明文。";

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    let addr = format!("{}:{}", cfg.bind, cfg.port);
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("无法监听 {addr}: {e}");
            std::process::exit(1);
        }
    };

    let mut store = Store::new(cfg.ttl_max, cfg.persist.clone());
    store.load();
    let restored = store.map.len();
    let srv = Arc::new(Server {
        store: Mutex::new(store),
        limiter: Mutex::new(Limiter::new(cfg.rate_limit)),
        token: cfg.token.clone(),
        started: Instant::now(),
    });

    // 落盘与过期清理走后台线程，请求路径上不做磁盘 IO
    {
        let srv = Arc::clone(&srv);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(FLUSH_EVERY);
                let mut store = srv.store.lock().unwrap();
                store.gc();
                store.save();
            }
        });
    }

    println!(
        "rd-signaling 监听 {addr}｜令牌 {}｜ttl 上限 {}s｜恢复 {restored} 条{}",
        if cfg.token.is_some() { "已启用" } else { "未设置" },
        cfg.ttl_max,
        cfg.persist
            .as_ref()
            .map(|p| format!("｜落盘 {}", p.display()))
            .unwrap_or_default()
    );

    serve(listener, srv);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(h: u8) -> (String, String, u64, String) {
        let h_hex = hex_encode(&[h; 32]);
        let ep_hex = hex_encode(b"203.0.113.7:9000");
        let exp = now() + 300;
        let sig = sign(&h_hex, &ep_hex, exp).unwrap();
        (h_hex, ep_hex, exp, sig)
    }

    #[test]
    fn signature_roundtrip_and_tamper() {
        let (h, ep, exp, sig) = sample(1);
        assert!(verify(&h, &ep, exp, &sig));
        assert!(!verify(&h, &ep, exp + 1, &sig), "改 exp 必须失效");
        let other_ep = hex_encode(b"203.0.113.8:9000");
        assert!(!verify(&h, &other_ep, exp, &sig), "改端点必须失效");
        let other_h = hex_encode(&[2u8; 32]);
        assert!(!verify(&other_h, &ep, exp, &sig), "改哈希必须失效");
        assert!(!verify(&h, &ep, exp, "zz"), "非十六进制签名必须拒绝");
    }

    #[test]
    fn announce_then_lookup() {
        let mut store = Store::new(600, None);
        let (h, ep, exp, sig) = sample(3);
        store.announce(&h, &ep, &sig, exp).unwrap();
        let got = store.lookup(&h).expect("应能查到");
        assert_eq!(got.ep, hex_encode(b"203.0.113.7:9000"));
        assert_eq!(got.exp, exp);
    }

    #[test]
    fn announce_uppercase_hash_is_normalized() {
        let mut store = Store::new(600, None);
        let (h, ep, exp, sig) = sample(4);
        let upper = h.to_ascii_uppercase();
        store.announce(&upper, &ep, &sig, exp).unwrap();
        assert!(store.lookup(&h).is_some());
    }

    #[test]
    fn announce_rejects_garbage() {
        let mut store = Store::new(600, None);
        let (h, ep, exp, sig) = sample(5);
        assert_eq!(
            store.announce("nothex", &ep, &sig, exp),
            Err(Reject::BadHash)
        );
        assert_eq!(
            store.announce(&h, "nothex", &sig, exp),
            Err(Reject::BadEndpoint)
        );
        assert_eq!(
            store.announce(&h, &hex_encode(b""), &sig, exp),
            Err(Reject::BadEndpoint)
        );
        assert_eq!(
            store.announce(&h, &ep, &sig, now() - 1),
            Err(Reject::BadExpiry)
        );
        assert_eq!(
            store.announce(&h, &ep, &sig, now() + 7200),
            Err(Reject::BadExpiry),
            "超过 ttl 上限的公告要拒绝，否则记录永不过期"
        );
        assert_eq!(
            store.announce(&h, &ep, &"00".repeat(32), exp),
            Err(Reject::BadSignature)
        );
    }

    #[test]
    fn expired_record_is_dropped_on_lookup() {
        let mut store = Store::new(600, None);
        let (h, ep, exp, sig) = sample(6);
        store.announce(&h, &ep, &sig, exp).unwrap();
        store.map.get_mut(&h).unwrap().exp = now() - 1;
        assert!(store.lookup(&h).is_none());
        assert!(store.map.is_empty(), "过期记录应顺手清掉");
    }

    #[test]
    fn limiter_caps_one_client() {
        let mut limiter = Limiter::new(RATE_LIMIT);
        for _ in 0..RATE_LIMIT {
            assert!(limiter.allow(7));
        }
        assert!(!limiter.allow(7), "超出配额必须被限流");
        assert!(limiter.allow(8), "别的客户端不受影响");
    }

    #[test]
    fn parse_request_reads_query_and_body() {
        let raw = b"POST /announce?x=1 HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\n{}";
        let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let req = parse_request(raw, pos).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/announce");
        assert_eq!(req.query_param("x").as_deref(), Some("1"));
        assert_eq!(req.header("host"), Some("a"));
        assert_eq!(req.body, b"{}");
    }

    /// 真起一个服务，把 announce/lookup/health 走一遍
    #[test]
    fn end_to_end_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = Arc::new(Server {
            store: Mutex::new(Store::new(600, None)),
            limiter: Mutex::new(Limiter::new(RATE_LIMIT)),
            token: None,
            started: Instant::now(),
        });
        std::thread::spawn(move || serve(listener, srv));

        let (h, ep, exp, sig) = sample(9);
        let body = serde_json::json!({"h": h, "ep": ep, "sig": sig, "exp": exp}).to_string();
        let (status, _) = http(addr, "POST", "/announce", Some(&body));
        assert_eq!(status, 200);

        let (status, text) = http(addr, "GET", &format!("/lookup?h={h}"), None);
        assert_eq!(status, 200);
        assert!(text.contains(&hex_encode(b"203.0.113.7:9000")));

        let (status, _) = http(addr, "GET", &format!("/lookup?h={}", "0".repeat(64)), None);
        assert_eq!(status, 404);

        let (status, text) = http(addr, "GET", "/health", None);
        assert_eq!(status, 200);
        assert!(text.contains("\"records\":1"));

        // 签名错的公告必须 400
        let bad = serde_json::json!({"h": h, "ep": ep, "sig": "00".repeat(32), "exp": exp});
        let (status, _) = http(addr, "POST", "/announce", Some(&bad.to_string()));
        assert_eq!(status, 400);
    }

    fn http(addr: std::net::SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        let payload = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }
}
