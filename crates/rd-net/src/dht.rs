//! Mainline DHT 公告与查询（#11 第 4 步）：BEP-5 KRPC + BEP-44 immutable with salt。
//!
//! 只做两件事：把自己的「码 → 地址」公告写到离 target 最近的几个节点上，
//! 以及按 target 取回公告。**不跑 DHT 节点、不遍历别人的数据**。
//!
//! 礼貌性约束：公告频率下限 5 分钟（由调用方保证），查找失败就停，不连刷。

use std::collections::{BTreeMap, HashSet};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rd_core::announce::{self, SALT};

/// 默认引导节点（公共 DHT 路由，几十万节点共享，用它是本分）
pub const ROUTERS: [&str; 3] = [
    "router.bittorrent.com:6881",
    "dht.transmissionbt.com:6881",
    "router.utorrent.com:6881",
];

const QUERY_TIMEOUT: Duration = Duration::from_millis(700);
const K: usize = 8;
const MAX_ROUNDS: usize = 3;

// ---------------------------------------------------------------- bencode

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum B {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<B>),
    Dict(BTreeMap<Vec<u8>, B>),
}

impl B {
    fn bytes(s: &[u8]) -> B {
        B::Bytes(s.to_vec())
    }

    fn dict(pairs: Vec<(&[u8], B)>) -> B {
        B::Dict(pairs.into_iter().map(|(k, v)| (k.to_vec(), v)).collect())
    }

    fn get(&self, key: &[u8]) -> Option<&B> {
        match self {
            B::Dict(m) => m.get(key),
            _ => None,
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            B::Bytes(b) => Some(b),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.as_bytes()?).ok()
    }


}

pub fn encode(v: &B) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

fn encode_into(v: &B, out: &mut Vec<u8>) {
    match v {
        B::Int(i) => {
            out.push(b'i');
            out.extend_from_slice(i.to_string().as_bytes());
            out.push(b'e');
        }
        B::Bytes(b) => {
            out.extend_from_slice(b.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(b);
        }
        B::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        B::Dict(map) => {
            out.push(b'd');
            for (k, val) in map {
                encode_into(&B::Bytes(k.clone()), out);
                encode_into(val, out);
            }
            out.push(b'e');
        }
    }
}

/// 解一个完整的 bencode 值，返回 (值, 用掉的字节数)
pub fn decode(data: &[u8]) -> Option<(B, usize)> {
    let (v, used) = decode_at(data, 0)?;
    Some((v, used))
}

fn decode_at(data: &[u8], pos: usize) -> Option<(B, usize)> {
    let first = *data.get(pos)?;
    match first {
        b'i' => {
            let end = pos + data[pos..].iter().position(|b| *b == b'e')?;
            let text = std::str::from_utf8(&data[pos + 1..end]).ok()?;
            Some((B::Int(text.parse().ok()?), end + 1))
        }
        b'l' => {
            let mut items = Vec::new();
            let mut p = pos + 1;
            loop {
                if *data.get(p)? == b'e' {
                    return Some((B::List(items), p + 1));
                }
                let (v, next) = decode_at(data, p)?;
                items.push(v);
                p = next;
            }
        }
        b'd' => {
            let mut map = BTreeMap::new();
            let mut p = pos + 1;
            loop {
                if *data.get(p)? == b'e' {
                    return Some((B::Dict(map), p + 1));
                }
                let (k, next) = decode_at(data, p)?;
                let key = k.as_bytes()?.to_vec();
                let (v, next2) = decode_at(data, next)?;
                map.insert(key, v);
                p = next2;
            }
        }
        b'0'..=b'9' => {
            let colon = pos + data[pos..].iter().position(|b| *b == b':')?;
            let len: usize = std::str::from_utf8(&data[pos..colon]).ok()?.parse().ok()?;
            let start = colon + 1;
            let end = start.checked_add(len)?;
            Some((B::Bytes(data.get(start..end)?.to_vec()), end))
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ KRPC

fn tid() -> [u8; 4] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut t = [0u8; 4];
    t.copy_from_slice(&nanos.to_be_bytes());
    t
}

fn query_packet(t: &[u8], method: &str, args: B) -> Vec<u8> {
    encode(&B::dict(vec![
        (b"t", B::bytes(t)),
        (b"y", B::bytes(b"q")),
        (b"q", B::bytes(method.as_bytes())),
        (b"a", args),
    ]))
}

/// 发一条查询并等应答；超时/对方不应答都返回 None
fn krpc(addr: SocketAddr, packet: &[u8], t: &[u8], timeout: Duration) -> Option<B> {
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.send_to(packet, addr).ok()?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => return None,
        };
        if from != addr {
            continue;
        }
        let (msg, _) = decode(&buf[..n])?;
        if msg.get(b"t").and_then(|v| v.as_bytes()) != Some(t) {
            continue;
        }
        if msg.get(b"y").and_then(|v| v.as_str()) != Some("r") {
            continue;
        }
        return msg.get(b"r").cloned();
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: [u8; 20],
    pub addr: SocketAddr,
}

fn parse_nodes(blob: &[u8]) -> Vec<Node> {
    blob.chunks_exact(26)
        .filter_map(|c| {
            let mut id = [0u8; 20];
            id.copy_from_slice(&c[..20]);
            let ip = [c[20], c[21], c[22], c[23]];
            let port = u16::from_be_bytes([c[24], c[25]]);
            let addr = SocketAddr::from((ip, port));
            Some(Node { id, addr })
        })
        .collect()
}

fn xor_distance(a: &[u8; 20], b: &[u8; 20]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn self_id() -> [u8; 20] {
    let mut id = [0u8; 20];
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seed = format!("rd-dht-{}-{}", std::process::id(), nanos);
    let digest = rd_core::announce::target_id(&seed);
    id.copy_from_slice(&digest);
    id
}

fn resolve_routers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for host in ROUTERS {
        if let Ok(addrs) = host.to_socket_addrs() {
            out.extend(addrs.take(1));
        }
    }
    out
}

/// 迭代查找离 target 最近的节点。只发 find_node，不碰别人的数据。
pub fn lookup(target: [u8; 20], seeds: &[SocketAddr], deadline: Instant) -> Vec<Node> {
    let mut candidates: BTreeMap<[u8; 20], Node> = BTreeMap::new();
    let mut queried: HashSet<[u8; 20]> = HashSet::new();
    for (i, addr) in seeds.iter().enumerate() {
        let mut id = [0u8; 20];
        id[0] = i as u8;
        id[19] = 0xFF;
        candidates.insert(id, Node { id, addr: *addr });
    }
    let me = self_id();
    for _ in 0..MAX_ROUNDS {
        if Instant::now() >= deadline {
            break;
        }
        let mut batch: Vec<Node> = candidates
            .values()
            .filter(|n| !queried.contains(&n.id))
            .cloned()
            .collect();
        batch.sort_by_key(|n| xor_distance(&n.id, &target));
        batch.truncate(K);
        if batch.is_empty() {
            break;
        }
        for node in batch {
            if Instant::now() >= deadline {
                break;
            }
            queried.insert(node.id);
            let t = tid();
            let args = B::dict(vec![
                (b"id", B::bytes(&me)),
                (b"target", B::bytes(&target)),
            ]);
            if let Some(r) = krpc(node.addr, &query_packet(&t, "find_node", args), &t, QUERY_TIMEOUT)
            {
                if let Some(blob) = r.get(b"nodes").and_then(|v| v.as_bytes()) {
                    for n in parse_nodes(blob) {
                        candidates.entry(n.id).or_insert(n);
                    }
                }
            }
        }
    }
    let mut nodes: Vec<Node> = candidates.into_values().collect();
    nodes.sort_by_key(|n| xor_distance(&n.id, &target));
    nodes
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 公告的载荷格式：`地址:端口|时间戳`
fn payload(addr: &str) -> Vec<u8> {
    format!("{addr}|{}", now_secs()).into_bytes()
}

fn parse_payload(plain: &[u8], max_age: u64) -> Option<String> {
    let text = std::str::from_utf8(plain).ok()?;
    let (addr, ts) = text.rsplit_once('|')?;
    let ts: u64 = ts.parse().ok()?;
    let age = now_secs().saturating_sub(ts);
    if age > max_age {
        return None;
    }
    Some(addr.to_string())
}

/// 把公告写到离 target 最近的几个节点上，返回成功写入的节点数
pub fn announce_to(code: &str, addr: &str, seeds: &[SocketAddr]) -> Result<usize, String> {
    announce_within(code, addr, seeds, Duration::from_secs(20))
}

/// 同 [`announce_to`]，但限制总耗时
pub fn announce_within(
    code: &str,
    addr: &str,
    seeds: &[SocketAddr],
    budget: Duration,
) -> Result<usize, String> {
    if addr.parse::<SocketAddr>().is_err() {
        return Err(format!("地址不合法: {addr}"));
    }
    let deadline = Instant::now() + budget;
    let target = announce::target_id(code);
    let nodes = lookup(target, seeds, deadline);
    if nodes.is_empty() {
        return Err("找不到任何 DHT 节点（网络不通或被拦截）".into());
    }
    let value = announce::seal(code, &payload(addr));
    let me = self_id();
    let mut stored = 0;
    for node in nodes.iter().take(K) {
        if Instant::now() >= deadline {
            break;
        }
        // 先 get 拿 token，再 put 写入
        let t = tid();
        let args = B::dict(vec![
            (b"id", B::bytes(&me)),
            (b"target", B::bytes(&target)),
            (b"salt", B::bytes(SALT)),
        ]);
        let Some(r) = krpc(node.addr, &query_packet(&t, "get", args), &t, QUERY_TIMEOUT) else {
            continue;
        };
        let Some(token) = r.get(b"token").and_then(|v| v.as_bytes()) else {
            continue;
        };
        let t = tid();
        let args = B::dict(vec![
            (b"id", B::bytes(&me)),
            (b"token", B::bytes(token)),
            // BEP-44：不可变条目必须带 k（target），否则节点会拒绝写入
            (b"k", B::bytes(&target)),
            (b"salt", B::bytes(SALT)),
            (b"v", B::bytes(&value)),
        ]);
        if krpc(node.addr, &query_packet(&t, "put", args), &t, QUERY_TIMEOUT).is_some() {
            stored += 1;
        }
    }
    if stored == 0 {
        return Err("没有节点接受公告（可能被对方的存储策略拒绝）".into());
    }
    Ok(stored)
}

/// 按识别码取回公告，返回地址
pub fn query_from(code: &str, seeds: &[SocketAddr], max_age: u64) -> Result<String, String> {
    query_within(code, seeds, max_age, Duration::from_secs(3))
}

/// 同 [`query_from`]，但限制总耗时（解析链里只给它几秒）
pub fn query_within(
    code: &str,
    seeds: &[SocketAddr],
    max_age: u64,
    budget: Duration,
) -> Result<String, String> {
    let deadline = Instant::now() + budget;
    let target = announce::target_id(code);
    let nodes = lookup(target, seeds, deadline);
    if nodes.is_empty() {
        return Err("找不到任何 DHT 节点（网络不通或被拦截）".into());
    }
    let me = self_id();
    for node in nodes.iter().take(K) {
        if Instant::now() >= deadline {
            break;
        }
        let t = tid();
        let args = B::dict(vec![
            (b"id", B::bytes(&me)),
            (b"target", B::bytes(&target)),
            (b"salt", B::bytes(SALT)),
        ]);
        let Some(r) = krpc(node.addr, &query_packet(&t, "get", args), &t, QUERY_TIMEOUT) else {
            continue;
        };
        let Some(v) = r.get(b"v").and_then(|v| v.as_bytes()) else {
            continue;
        };
        let Some(plain) = announce::open(code, v) else {
            continue;
        };
        if let Some(addr) = parse_payload(&plain, max_age) {
            return Ok(addr);
        }
    }
    Err("DHT 里没有这个识别码的有效公告（对方可能不在线）".into())
}

/// 用公共路由做一次公告
pub fn announce(code: &str, addr: &str) -> Result<usize, String> {
    let seeds = public_seeds();
    if seeds.is_empty() {
        return Err("路由节点域名解析失败（检查 DNS / 网络）".into());
    }
    announce_to(code, addr, &seeds)
}

/// 用公共路由查一次
pub fn query(code: &str, max_age: u64) -> Result<String, String> {
    let seeds = public_seeds();
    if seeds.is_empty() {
        return Err("路由节点域名解析失败（检查 DNS / 网络）".into());
    }
    query_from(code, &seeds, max_age)
}

/// 给每个引导节点发一次 find_node，返回应答个数（自检用：0 表示 UDP 6881 被拦）
pub fn probe(seeds: &[SocketAddr], timeout: Duration) -> usize {
    let me = self_id();
    let target = announce::target_id("probe");
    let mut answered = 0;
    for addr in seeds {
        let t = tid();
        let args = B::dict(vec![
            (b"id", B::bytes(&me)),
            (b"target", B::bytes(&target)),
        ]);
        if krpc(*addr, &query_packet(&t, "find_node", args), &t, timeout).is_some() {
            answered += 1;
        }
    }
    answered
}

/// 设这个环境变量 = 关闭 DHT 解析（只走局域网 / 自建信令）
pub const DISABLE_ENV: &str = "RD_NO_DHT";

/// 公共路由地址（解析链里直接复用）
pub fn public_seeds() -> Vec<SocketAddr> {
    resolve_routers()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bencode_roundtrip() {
        let v = B::dict(vec![
            (b"a", B::Int(-3)),
            (b"b", B::bytes(b"hello")),
            (b"c", B::List(vec![B::Int(1), B::bytes(b"x")])),
            (b"d", B::dict(vec![(b"e", B::bytes(b""))])),
        ]);
        let raw = encode(&v);
        let (back, used) = decode(&raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(back, v);
    }

    #[test]
    fn bencode_rejects_truncated() {
        assert!(decode(b"i12").is_none());
        assert!(decode(b"5:abc").is_none());
        assert!(decode(b"d3:abc").is_none());
        assert!(decode(b"x").is_none());
    }

    #[test]
    fn compact_nodes_are_parsed() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&[7u8; 20]);
        blob.extend_from_slice(&[192, 168, 1, 2]);
        blob.extend_from_slice(&9000u16.to_be_bytes());
        let nodes = parse_nodes(&blob);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].addr.to_string(), "192.168.1.2:9000");
        assert_eq!(nodes[0].id, [7u8; 20]);
    }

    #[test]
    fn payload_has_timestamp_and_expires() {
        let p = payload("1.2.3.4:9000");
        assert_eq!(parse_payload(&p, 600).unwrap(), "1.2.3.4:9000");
        let stale = b"1.2.3.4:9000|1".to_vec();
        assert!(parse_payload(&stale, 600).is_none(), "太旧的公告不用");
        assert!(parse_payload(b"1.2.3.4:9000", 600).is_none(), "没有时间戳要拒");
    }

    /// 假 DHT 节点：应答 find_node / get / put，把 immutable 值存在内存里
    fn spawn_stub_node() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut stored: BTreeMap<Vec<u8>, B> = BTreeMap::new();
            // 测试只会有有限次查询，收到 put 后多撑几轮就退出
            for _ in 0..64 {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    return;
                };
                let Some((msg, _)) = decode(&buf[..n]) else {
                    continue;
                };
                let t = msg.get(b"t").and_then(|v| v.as_bytes()).unwrap_or(b"");
                let method = msg.get(b"q").and_then(|v| v.as_str()).unwrap_or("");
                let reply = match method {
                    "find_node" => B::dict(vec![
                        (b"id", B::bytes(&[9u8; 20])),
                        (b"nodes", B::bytes(&[])),
                    ]),
                    "get" => {
                        let mut pairs: Vec<(&[u8], B)> = vec![
                            (b"id".as_slice(), B::bytes(&[9u8; 20])),
                            (b"token".as_slice(), B::bytes(b"tk")),
                        ];
                        if let Some(v) = stored.get(b"v".as_slice()) {
                            pairs.push((b"v".as_slice(), v.clone()));
                        }
                        B::dict(pairs)
                    }
                    "put" => {
                        if let Some(v) = msg.get(b"a").and_then(|a| a.get(b"v")) {
                            stored.insert(b"v".to_vec(), v.clone());
                        }
                        B::dict(vec![(b"id", B::bytes(&[9u8; 20]))])
                    }
                    _ => B::dict(vec![(b"id", B::bytes(&[9u8; 20]))]),
                };
                let packet = encode(&B::dict(vec![
                    (b"t", B::bytes(t)),
                    (b"y", B::bytes(b"r")),
                    (b"r", reply),
                ]));
                let _ = sock.send_to(&packet, from);
            }
        });
        (addr, handle)
    }

    #[test]
    fn announce_then_query_through_stub_node() {
        let (addr, handle) = spawn_stub_node();
        let seeds = vec![addr];
        let stored = announce_to("151837696", "203.0.113.7:9000", &seeds).unwrap();
        assert_eq!(stored, 1);
        let got = query_from("151837696", &seeds, 600).unwrap();
        assert_eq!(got, "203.0.113.7:9000");
        drop(handle);
    }

    #[test]
    fn query_with_wrong_code_finds_nothing() {
        let (addr, handle) = spawn_stub_node();
        let seeds = vec![addr];
        announce_to("151837696", "203.0.113.7:9000", &seeds).unwrap();
        assert!(query_from("151837697", &seeds, 600).is_err(), "别的码解不开公告");
        drop(handle);
    }

    /// 真实网络探测：`cargo test -p rd-net -- --ignored live_dht_roundtrip`
    #[test]
    #[ignore]
    fn live_dht_roundtrip() {
        let seeds = public_seeds();
        assert!(!seeds.is_empty(), "路由域名要能解析");
        let stored = announce("151837696", "203.0.113.7:9000").expect("公告失败");
        println!("写入 {stored} 个节点");
        let got = query("151837696", 600).expect("查询失败");
        assert_eq!(got, "203.0.113.7:9000");
    }
}
