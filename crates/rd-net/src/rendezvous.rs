//! 识别码 → 地址解析。
//!
//! 对应 issue #11 的三级解析，自上而下尝试，前一级命中就不再往下走：
//!
//! 1. 局域网广播（`lan`，#46，已实现）——同网段对端会应答，< 1 秒
//! 2. 记忆地址（本模块）——上次连过的地址，纯本地，不发包
//! 3. DHT 公告（#11 第 4 步，未实现）
//!
//! 上层只调用 [`resolve`]，加新的一级不影响调用点。

use rd_core::codec::Code;
use rd_core::devices::DeviceList;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// 识别码本身不合法（含校验位错误）
    InvalidCode(rd_core::codec::CodeError),
    /// 这台设备从没连过，本地没有任何记录
    NoHistory,
    /// 有记录，但里面的地址不可解析
    NotResolved,
    /// 网络级解析整体超时（第①/③级用）
    Timeout,
    /// 网络级解析失败（第①/③级用）
    Network(String),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::InvalidCode(e) => write!(f, "{e}"),
            ResolveError::NoHistory => write!(
                f,
                "没有这台设备的连接记录。先直接连一次（rd play --connect <地址>），\
                 或者确认识别码没变（本版重新派生了识别码，与旧版不一致）"
            ),
            ResolveError::NotResolved => write!(
                f,
                "记录里的地址无法使用（可能被手工改坏了）。用 rd devices rm <识别码> 删掉再重连"
            ),
            ResolveError::Timeout => write!(f, "解析超时：局域网和公告都没有回应"),
            ResolveError::Network(e) => write!(f, "解析失败: {e}"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// 地址是从哪一级解析出来的（决定给用户的提示文案）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// mDNS 服务发现
    Mdns,
    /// 自托管信令（#17）
    Signaling,
    /// 公共 DHT 公告（#11）
    Dht,
    /// MQTT 公告
    Mqtt,
    /// 局域网广播
    Lan,
    /// 上次连过的地址
    Remembered,
}

impl Source {
    pub fn label(&self) -> &'static str {
        match self {
            Source::Mdns => "mDNS",
            Source::Signaling => "自建信令",
            Source::Dht => "DHT 公告",
            Source::Mqtt => "MQTT 公告",
            Source::Lan => "局域网广播",
            Source::Remembered => "记忆地址",
        }
    }
}

/// 解析结果：候选地址 + 来源
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub addrs: Vec<SocketAddr>,
    pub source: Source,
}

/// 把识别码解析成候选地址，按尝试顺序排列。
///
/// `timeout` 是解析总预算：第①级（广播）最多用 0.8 秒，剩余时间留给后续的
/// 网络级解析（DHT）。第②级是本地查表，不消耗时间也不发包。
pub fn resolve(
    code: Code,
    devices: &DeviceList,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    resolve_verbose(code, devices, timeout).map(|r| r.addrs)
}

/// 同 [`resolve`]，额外返回地址来自哪一级，供界面/命令行显示
pub fn resolve_verbose(
    code: Code,
    devices: &DeviceList,
    timeout: Duration,
) -> Result<Resolved, ResolveError> {
    // 第①级 mDNS：标准服务发现，跨网段设备也能应答
    let mdns_budget = timeout.min(Duration::from_millis(500));
    for (from, e) in crate::mdns::query(mdns_budget) {
        if e.id == code.digits() {
            return Ok(Resolved {
                addrs: vec![SocketAddr::new(from.ip(), e.port)],
                source: Source::Mdns,
            });
        }
    }

    // 第①级局域网广播。命中就不必再看历史地址——对端可能已经换了 IP。
    // 预算封顶 0.8 秒（#11 要求局域网 < 1 秒），外层 timeout 更小就听外层的。
    let lan_budget = timeout.min(crate::lan::QUERY_BUDGET);
    let answers = crate::lan::query(&code.digits(), lan_budget);
    if let Some((from, ans)) = answers.first() {
        return Ok(Resolved {
            addrs: vec![SocketAddr::new(from.ip(), ans.port)],
            source: Source::Lan,
        });
    }

    // 第③级：自托管信令（#17，只在配置了地址时使用）
    if crate::signaling::enabled() {
        let budget = timeout.min(Duration::from_millis(1500));
        if let Ok(text) = crate::signaling::lookup(&code.digits(), budget) {
            if let Ok(addr) = text.trim().parse::<SocketAddr>() {
                return Ok(Resolved {
                    addrs: vec![addr],
                    source: Source::Signaling,
                });
            }
        }
    }

    // 第④级：公共 DHT 公告（#11）。慢（几秒），所以排在信令之后。
    // 设 RD_NO_DHT=1 可关掉，适合只想走局域网/自建信令的人。
    if std::env::var(crate::dht::DISABLE_ENV).is_err() {
        let budget = timeout.min(Duration::from_secs(3));
        if let Ok(text) = crate::dht::query_within(&code.digits(), &crate::dht::public_seeds(), 900, budget)
        {
            if let Ok(addr) = text.trim().parse::<SocketAddr>() {
                return Ok(Resolved {
                    addrs: vec![addr],
                    source: Source::Dht,
                });
            }
        }
    }

    // 第③级：MQTT 公告（只在配置了 broker 时使用）
    if std::env::var(crate::mqtt::BROKER_ENV).is_ok() {
        if let Ok(text) = crate::mqtt::resolve(&code.digits(), Duration::from_secs(2)) {
            if let Ok(addr) = text.trim().parse::<SocketAddr>() {
                return Ok(Resolved {
                    addrs: vec![addr],
                    source: Source::Mqtt,
                });
            }
        }
    }

    // 第②级：记忆地址
    let Some(entry) = devices.find(&code.digits()) else {
        // 第③级（公告）尚未实现，到这里就是没找到
        return Err(ResolveError::NoHistory);
    };
    let addr = entry
        .addr
        .trim()
        .parse::<SocketAddr>()
        .map_err(|_| ResolveError::NotResolved)?;
    Ok(Resolved {
        addrs: vec![addr],
        source: Source::Remembered,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(seed: u8) -> Code {
        Code::from_pubkey(&[seed; 32])
    }

    fn devices_with(seed: u8, addr: &str) -> DeviceList {
        let mut list = DeviceList::new();
        assert!(list.touch(&code(seed).digits(), addr, "测试设备", 100));
        list
    }

    #[test]
    fn remembered_address_is_resolved() {
        let list = devices_with(1, "192.168.1.10:9000");
        let got = resolve(code(1), &list, short_budget()).unwrap();
        assert_eq!(got, vec!["192.168.1.10:9000".parse().unwrap()]);
        let verbose = resolve_verbose(code(1), &list, short_budget()).unwrap();
        assert_eq!(verbose.source, Source::Remembered);
    }

    #[test]
    fn ipv6_address_is_resolved() {
        let list = devices_with(2, "[2408:8207:1234::5]:9000");
        let got = resolve(code(2), &list, short_budget()).unwrap();
        assert_eq!(got, vec!["[2408:8207:1234::5]:9000".parse().unwrap()]);
    }

    #[test]
    fn unknown_code_has_no_history() {
        let list = devices_with(3, "192.168.1.10:9000");
        assert_eq!(
            resolve(code(4), &list, short_budget()),
            Err(ResolveError::NoHistory)
        );
    }

    #[test]
    fn empty_list_has_no_history() {
        let list = DeviceList::new();
        assert_eq!(
            resolve(code(5), &list, short_budget()),
            Err(ResolveError::NoHistory)
        );
    }

    #[test]
    fn broken_address_is_not_resolved() {
        let list = devices_with(6, "这不是地址");
        assert_eq!(
            resolve(code(6), &list, short_budget()),
            Err(ResolveError::NotResolved)
        );
    }

    #[test]
    fn lookup_ignores_formatting_of_input() {
        // 用户输入带空格/连字符也能命中（Code::parse 归一化后再查）
        let list = devices_with(7, "10.0.0.2:9000");
        let parsed = Code::parse(&code(7).format()).unwrap();
        let got = resolve(parsed, &list, short_budget()).unwrap();
        assert_eq!(got, vec!["10.0.0.2:9000".parse().unwrap()]);
    }

    /// 单元测试里缩短广播等待，避免每条用例白等 0.8 秒
    fn short_budget() -> Duration {
        Duration::from_millis(1)
    }
}
