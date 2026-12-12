//! 识别码 → 地址解析。
//!
//! 对应 issue #11 的三级解析，自上而下尝试，前一级命中就不再往下走：
//!
//! 1. 局域网广播（#46，未实现）
//! 2. 记忆地址（本模块，已实现）——上次连过的地址，纯本地，不发包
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

/// 把识别码解析成候选地址，按尝试顺序排列。
///
/// `timeout` 是网络级的整体预算（第①/③级用）。本轮只有本地记忆地址，
/// 不消耗时间也不发包，所以现在不生效；参数保留是为了避免后续加级时改签名。
pub fn resolve(
    code: Code,
    devices: &DeviceList,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let _ = timeout;

    // 第②级：记忆地址
    let Some(entry) = devices.find(&code.digits()) else {
        // 第①级（广播）与第③级（公告）尚未实现，到这里就是没找到
        return Err(ResolveError::NoHistory);
    };
    let addr = entry
        .addr
        .trim()
        .parse::<SocketAddr>()
        .map_err(|_| ResolveError::NotResolved)?;
    Ok(vec![addr])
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
        let got = resolve(code(1), &list, Duration::from_secs(2)).unwrap();
        assert_eq!(got, vec!["192.168.1.10:9000".parse().unwrap()]);
    }

    #[test]
    fn ipv6_address_is_resolved() {
        let list = devices_with(2, "[2408:8207:1234::5]:9000");
        let got = resolve(code(2), &list, Duration::from_secs(2)).unwrap();
        assert_eq!(got, vec!["[2408:8207:1234::5]:9000".parse().unwrap()]);
    }

    #[test]
    fn unknown_code_has_no_history() {
        let list = devices_with(3, "192.168.1.10:9000");
        assert_eq!(
            resolve(code(4), &list, Duration::from_secs(2)),
            Err(ResolveError::NoHistory)
        );
    }

    #[test]
    fn empty_list_has_no_history() {
        let list = DeviceList::new();
        assert_eq!(
            resolve(code(5), &list, Duration::from_secs(2)),
            Err(ResolveError::NoHistory)
        );
    }

    #[test]
    fn broken_address_is_not_resolved() {
        let list = devices_with(6, "这不是地址");
        assert_eq!(
            resolve(code(6), &list, Duration::from_secs(2)),
            Err(ResolveError::NotResolved)
        );
    }

    #[test]
    fn lookup_ignores_formatting_of_input() {
        // 用户输入带空格/连字符也能命中（Code::parse 归一化后再查）
        let list = devices_with(7, "10.0.0.2:9000");
        let parsed = Code::parse(&code(7).format()).unwrap();
        let got = resolve(parsed, &list, Duration::from_secs(2)).unwrap();
        assert_eq!(got, vec!["10.0.0.2:9000".parse().unwrap()]);
    }
}
