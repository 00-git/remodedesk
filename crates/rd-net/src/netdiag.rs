//! 网络诊断：回答"为什么连不上"，而不是只丢一个超时。
//!
//! 对应 issue #16 的三件事：
//!
//! 1. 公网 IPv4 与 NAT 行为（两次 STUN 查询比较映射端口）
//! 2. 是否在运营商级 NAT（`100.64.0.0/10`）后面
//! 3. IPv6 有没有地址、能不能出站（入站本地判断不了，只能标"未知"）
//!
//! 只发往公共 STUN / 公共 DNS，不扫描、不探测任何第三方地址。

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use crate::stun;

/// 第二台 STUN 服务器：同一 socket 再问一次，比较映射端口
pub const SECOND_SERVER: &str = "stun.cloudflare.com:3478";
/// IPv6 出站探测目标（公共 DNS，只做 TCP 连接）
pub const V6_PROBE: &str = "[2606:4700:4700::1111]:53";
/// 未在 CGNAT 网段
const CGNAT_PREFIX: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatKind {
    /// 映射稳定，可以打洞
    Cone,
    /// 端口随目标变化，打洞困难
    Symmetric,
    /// 拿不到两次映射，无法判断
    Unknown,
}

impl NatKind {
    pub fn label(&self) -> &'static str {
        match self {
            NatKind::Cone => "锥型（可以打洞）",
            NatKind::Symmetric => "对称型（打洞困难）",
            NatKind::Unknown => "未知（没拿到公网映射）",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V6Status {
    NoAddress,
    OutboundOk,
    OutboundFail,
}

impl V6Status {
    pub fn label(&self) -> &'static str {
        match self {
            V6Status::NoAddress => "没有 IPv6 地址",
            V6Status::OutboundOk => "地址存在，出站可用",
            V6Status::OutboundFail => "有地址，但出站不通",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub local_v4: Option<Ipv4Addr>,
    pub public_v4: Option<SocketAddr>,
    pub public_v4_alt: Option<SocketAddr>,
    pub nat: NatKind,
    pub cgnat: bool,
    pub v6_addr: Option<Ipv6Addr>,
    pub v6: V6Status,
    /// 入站可达性本地无法判断，必须真的被连一次才知道
    pub v6_inbound: &'static str,
    pub advice: Vec<String>,
}

/// 两次映射一致 → 锥型；端口不同 → 对称型
pub fn classify(first: Option<SocketAddr>, second: Option<SocketAddr>) -> NatKind {
    match (first, second) {
        (Some(a), Some(b)) if a.port() == b.port() => NatKind::Cone,
        (Some(_), Some(_)) => NatKind::Symmetric,
        _ => NatKind::Unknown,
    }
}

/// 本地地址是否落在 100.64.0.0/10
pub fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == CGNAT_PREFIX.octets()[0] && (64..=127).contains(&o[1])
}

/// 本机用于出网的 IPv4（不发包，只看路由选中的源地址）
pub fn local_v4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    sock.connect(("8.8.8.8", 80)).ok()?;
    match sock.local_addr().ok()? {
        SocketAddr::V4(a) if !a.ip().is_loopback() && !a.ip().is_unspecified() => Some(*a.ip()),
        _ => None,
    }
}

/// 本机用于出网的 IPv6
pub fn local_v6() -> Option<Ipv6Addr> {
    let sock = UdpSocket::bind("[::]:0").ok()?;
    sock.connect(V6_PROBE).ok()?;
    match sock.local_addr().ok()? {
        SocketAddr::V6(a) if !a.ip().is_loopback() && !a.ip().is_unspecified() => Some(*a.ip()),
        _ => None,
    }
}

/// IPv6 出站是否通（一次 TCP 连接，1.5 秒预算）
pub fn v6_outbound() -> bool {
    let Ok(addr) = V6_PROBE.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(1500)).is_ok()
}

fn advice_for(r: &Report) -> Vec<String> {
    let mut v = Vec::new();
    if r.public_v4.is_none() {
        v.push("没拿到公网映射：可能没有外网出口，或 STUN 被防火墙拦截".to_string());
    }
    if r.cgnat {
        v.push("你在运营商级 NAT 后面（100.64/10）：固定 IP 不存在，打洞成功率低".to_string());
    }
    if r.nat == NatKind::Symmetric {
        v.push("对称型 NAT：陌生人之间很难直连，建议同局域网、IPv6 或 Tailscale/ZeroTier 之类组网".to_string());
    }
    match r.v6 {
        V6Status::NoAddress => v.push(
            "没有 IPv6：多数路由器默认不开启前缀下发，打开后常能绕过 NAT 直连".to_string(),
        ),
        V6Status::OutboundOk => v.push(
            "IPv6 出站正常；入站很可能被光猫/路由器的 IPv6 防火墙挡住，需要放行或被对方先发起"
                .to_string(),
        ),
        V6Status::OutboundFail => {
            v.push("有 IPv6 地址但出站不通：可能是隧道的 MTU 问题或上游拦截".to_string())
        }
    }
    v.push("同一局域网时只需输入九位识别码（UDP 广播发现，默认端口 9009）".to_string());
    v
}

/// 跑一次完整诊断（总预算约 5 秒）
pub fn diag() -> Report {
    let local_v4 = local_v4();

    let mut public_v4 = None;
    let mut public_v4_alt = None;
    if let Ok(sock) = UdpSocket::bind(("0.0.0.0", 0)) {
        if let Ok((addr, _server)) = stun::query_any(&sock) {
            public_v4 = Some(addr);
            // 同一个 socket 换一台服务器：NAT 若按目标端口换映射，这里就会变
            public_v4_alt = stun::query_on(&sock, SECOND_SERVER).ok();
        }
    }

    let v6_addr = local_v6();
    let v6 = match v6_addr {
        None => V6Status::NoAddress,
        Some(_) if v6_outbound() => V6Status::OutboundOk,
        Some(_) => V6Status::OutboundFail,
    };

    let mut r = Report {
        local_v4,
        public_v4,
        public_v4_alt,
        nat: classify(public_v4, public_v4_alt),
        cgnat: local_v4.map(is_cgnat).unwrap_or(false),
        v6_addr,
        v6,
        v6_inbound: "未知（只有对端真的连进来一次才能确认）",
        advice: Vec::new(),
    };
    r.advice = advice_for(&r);
    r
}

/// 人读输出
pub fn render(r: &Report) -> String {
    let mut s = String::new();
    s.push_str("你的网络\n");
    s.push_str(&format!(
        "  局域网 IPv4   {}\n",
        r.local_v4.map(|a| a.to_string()).unwrap_or_else(|| "（没有）".into())
    ));
    s.push_str(&format!(
        "  公网 IPv4     {}\n",
        r.public_v4.map(|a| a.to_string()).unwrap_or_else(|| "（没拿到映射）".into())
    ));
    s.push_str(&format!("  NAT 行为      {}\n", r.nat.label()));
    s.push_str(&format!(
        "  运营商级 NAT  {}\n",
        if r.cgnat { "是" } else { "否" }
    ));
    s.push_str(&format!(
        "  IPv6 地址     {}\n",
        r.v6_addr.map(|a| a.to_string()).unwrap_or_else(|| "（没有）".into())
    ));
    s.push_str(&format!("  IPv6 状态     {}\n", r.v6.label()));
    s.push_str(&format!("  IPv6 入站     {}\n", r.v6_inbound));
    s.push_str("建议\n");
    for a in &r.advice {
        s.push_str(&format!("  · {a}\n"));
    }
    s
}

/// 机器读输出（供 UI 消费；不引入 serde，手写够用）
pub fn to_json(r: &Report) -> String {
    fn opt_addr(a: Option<SocketAddr>) -> String {
        match a {
            Some(a) => format!("\"{}\"", a),
            None => "null".to_string(),
        }
    }
    format!(
        concat!(
            "{{",
            "\"local_v4\":{},",
            "\"public_v4\":{},",
            "\"public_v4_alt\":{},",
            "\"nat\":\"{}\",",
            "\"cgnat\":{},",
            "\"v6_addr\":{},",
            "\"v6\":\"{}\",",
            "\"v6_inbound_known\":false,",
            "\"advice\":[{}]",
            "}}"
        ),
        match r.local_v4 {
            Some(a) => format!("\"{a}\""),
            None => "null".into(),
        },
        opt_addr(r.public_v4),
        opt_addr(r.public_v4_alt),
        match r.nat {
            NatKind::Cone => "cone",
            NatKind::Symmetric => "symmetric",
            NatKind::Unknown => "unknown",
        },
        r.cgnat,
        match r.v6_addr {
            Some(a) => format!("\"{a}\""),
            None => "null".into(),
        },
        match r.v6 {
            V6Status::NoAddress => "no-address",
            V6Status::OutboundOk => "outbound-ok",
            V6Status::OutboundFail => "outbound-fail",
        },
        r.advice
            .iter()
            .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(",")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_port_means_cone() {
        let a: SocketAddr = "203.0.113.7:41234".parse().unwrap();
        let b: SocketAddr = "198.51.100.9:41234".parse().unwrap();
        assert_eq!(classify(Some(a), Some(b)), NatKind::Cone);
    }

    #[test]
    fn different_port_means_symmetric() {
        let a: SocketAddr = "203.0.113.7:41234".parse().unwrap();
        let b: SocketAddr = "198.51.100.9:51234".parse().unwrap();
        assert_eq!(classify(Some(a), Some(b)), NatKind::Symmetric);
    }

    #[test]
    fn missing_mapping_is_unknown() {
        assert_eq!(classify(None, None), NatKind::Unknown);
        let a: SocketAddr = "203.0.113.7:41234".parse().unwrap();
        assert_eq!(classify(Some(a), None), NatKind::Unknown);
    }

    #[test]
    fn cgnat_range_boundaries() {
        assert!(is_cgnat(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_cgnat(Ipv4Addr::new(100, 127, 255, 255)));
        assert!(!is_cgnat(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(!is_cgnat(Ipv4Addr::new(100, 128, 0, 1)));
        assert!(!is_cgnat(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_cgnat(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn json_is_well_formed() {
        let r = Report {
            local_v4: Some(Ipv4Addr::new(192, 168, 1, 10)),
            public_v4: Some("203.0.113.7:41234".parse().unwrap()),
            public_v4_alt: None,
            nat: NatKind::Symmetric,
            cgnat: true,
            v6_addr: None,
            v6: V6Status::NoAddress,
            v6_inbound: "未知",
            advice: vec!["含\"引号\"的建议".to_string()],
        };
        let j = to_json(&r);
        assert!(j.starts_with('{') && j.ends_with('}'));
        assert!(j.contains("\"nat\":\"symmetric\""));
        assert!(j.contains("\"cgnat\":true"));
        assert!(j.contains("\\\"引号\\\""));
        assert!(j.contains("\"public_v4_alt\":null"));
    }

    #[test]
    fn advice_mentions_symmetric_and_ipv6() {
        let r = Report {
            local_v4: Some(Ipv4Addr::new(100, 64, 1, 1)),
            public_v4: None,
            public_v4_alt: None,
            nat: NatKind::Symmetric,
            cgnat: true,
            v6_addr: None,
            v6: V6Status::NoAddress,
            v6_inbound: "未知",
            advice: Vec::new(),
        };
        let mut r = r;
        r.advice = advice_for(&r);
        let all = r.advice.join("\n");
        assert!(all.contains("运营商级 NAT"));
        assert!(all.contains("对称型"));
        assert!(all.contains("IPv6"));
        assert!(all.contains("9009"));
    }
}
