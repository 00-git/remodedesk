//! 把 rd-core 的握手接到真实 UDP 连接上。
//!
//! 控制端主动发起，被控端等待；握手成功后双方拿到同一套会话密钥，
//! 之后的帧和控制包全部加密（见 rd-net 的 session 逻辑）。

use rd_core::handshake::{
    encode_fail, ClientHandshake, CodeKind, CodeSpec, HostHandshake, HostPolicy, Session,
};
use rd_core::identity::Identity;
use rd_core::trust::{Permission, TrustStore};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 老的 `TrustStore` + 单个配对码 → 握手策略（#39 之后由 access.json 直接构造）
fn policy_from_trust(trust: &TrustStore, code: Option<String>) -> HostPolicy {
    HostPolicy {
        allow_control: true,
        codes: code
            .map(|c| {
                vec![CodeSpec {
                    kind: CodeKind::Temp,
                    code: c,
                }]
            })
            .unwrap_or_default(),
        trusted: trust
            .list()
            .iter()
            .map(|d| rd_core::access::PairedDevice {
                id: rd_core::identity::format_id(&d.pubkey).replace(' ', ""),
                name: d.name.clone(),
                pk: d.pubkey.iter().map(|b| format!("{b:02x}")).collect(),
                added: d.added_at,
                permission: d.permission,
                assist: false,
            })
            .collect(),
    }
}

/// 控制端：向被控端发起握手。`code` 是首次配对时被控端屏幕上显示的 6 位码。
pub fn client_handshake(
    tx: &rd_net::UdpSender,
    id: &Identity,
    code: Option<String>,
) -> Result<Arc<Session>, String> {
    let mut ch = ClientHandshake::new(id, code).map_err(|e| e.to_string())?;
    let hello = ch.hello();
    let deadline = Instant::now() + Duration::from_secs(8);
    // 重发 HELLO 直到拿到 REPLY：UDP 会丢包，对端也可能刚起来
    while Instant::now() < deadline {
        tx.send_raw(&hello).map_err(|e| format!("发送 HELLO 失败: {e}"))?;
        let got_reply = false;
        let round = Instant::now() + Duration::from_millis(1200);
        while Instant::now() < round {
            let Some(reply) = tx.recv_raw(200) else {
                continue;
            };
            // 不是 REPLY 的包（比如别人发的控制包）直接跳过
            let Ok(auth) = ch.on_reply(&reply) else {
                continue;
            };
            tx.send_raw(&auth).map_err(|e| format!("发送 AUTH 失败: {e}"))?;
            let wait = Instant::now() + Duration::from_secs(3);
            while Instant::now() < wait {
                let Some(ok) = tx.recv_raw(200) else {
                    continue;
                };
                match ch.on_ok(&ok) {
                    Ok(session) => return Ok(Arc::new(session)),
                    Err(e) => return Err(format!("握手被拒绝: {e}")),
                }
            }
            return Err("被控端没有回 OK".into());
        }
        if got_reply {
            break;
        }
    }
    Err("握手超时：对端没有响应（地址错了？被控端没开 --secure？）".into())
}

/// 被控端：等待控制端握手。成功后返回会话。
///
/// `code` 是本次连接的配对码；已在授权列表里的设备不需要它。
pub fn host_handshake(
    rx: &mut rd_net::UdpReceiver,
    id: &Identity,
    trust: &mut TrustStore,
    code: Option<String>,
    confirm: &dyn Fn(&str, &str) -> bool,
) -> Result<Arc<Session>, String> {
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut last_err: Option<String> = None;

    while Instant::now() < deadline {
        let Some((pkt, from)) = rx.recv_raw(500) else {
            continue;
        };
        // 每次来一个 HELLO 都重建状态机（可能是别人在扫）
        let mut hh = HostHandshake::new(id, policy_from_trust(trust, code.clone()));
        let reply = match hh.on_hello(&pkt) {
            Ok(r) => r,
            Err(_) => continue, // 不是握手包，忽略
        };
        rx.send_raw_to(reply.bytes(), from)
            .map_err(|e| format!("发送 REPLY 失败: {e}"))?;
        if reply.is_reject() {
            last_err = Some("本机已关闭远程控制".into());
            continue;
        }

        let Some((auth_pkt, from2)) = rx.recv_raw(3000) else {
            last_err = Some("控制端没有回 AUTH".into());
            continue;
        };
        if from2 != from {
            last_err = Some("AUTH 来源地址不一致".into());
            continue;
        }
        let (resp, outcome) = hh.on_auth(&auth_pkt);
        match outcome {
            Ok(o) => {
                if o.newly_paired {
                    // 首次配对必须由本机用户在图形界面确认：
                    // 否则任何能远程执行命令的人都能把设备加进白名单。
                    let peer_id = rd_core::identity::format_id(&o.peer_pubkey);
                    if !confirm(&peer_id, &from.to_string()) {
                        // 拒绝必须回 FAIL。先回 OK 的话对端会以为握手成功，
                        // 然后一直推流却收不到画面。
                        rx.send_raw_to(&encode_fail("本机用户拒绝了这次授权"), from)
                            .map_err(|e| format!("发送结果失败: {e}"))?;
                        last_err = Some("本机用户拒绝了这次授权".into());
                        continue;
                    }
                    let _ = trust.add(o.peer_pubkey, "配对设备", Permission::Control, now_secs());
                    let _ = trust.save();
                }
                rx.send_raw_to(&resp, from).map_err(|e| format!("发送结果失败: {e}"))?;
                return Ok(Arc::new(o.session));
            }
            Err(e) => {
                rx.send_raw_to(&resp, from).map_err(|e| format!("发送结果失败: {e}"))?;
                last_err = Some(e.to_string());
                continue;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "等待控制端超时".into()))
}

/// 生成 6 位配对码（用时间纳秒低位，够用；不是密码学级别，只用一次）
pub fn generate_code() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{:06}", (nanos as u64 % 900_000) + 100_000)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 被控端：在自己的绑定端口上等控制端连上来，握手成功后返回对端地址。
///
/// 和 `host_handshake` 的区别是：这里用的是发送端 socket（未连接状态），
/// 握手完成后调用方直接 `connect_to(peer)` 就能开始推流。
pub fn host_handshake_on_sender(
    tx: &rd_net::UdpSender,
    id: &Identity,
    trust: &mut TrustStore,
    code: Option<String>,
    confirm: &dyn Fn(&str, &str) -> bool,
) -> Result<(Arc<Session>, std::net::SocketAddr), String> {
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut last_err: Option<String> = None;

    while Instant::now() < deadline {
        let Some((pkt, from)) = tx.recv_raw_from(500) else {
            continue;
        };
        let mut hh = HostHandshake::new(id, policy_from_trust(trust, code.clone()));
        let reply = match hh.on_hello(&pkt) {
            Ok(r) => r,
            Err(_) => continue, // 不是握手包
        };
        tx.send_raw_to(reply.bytes(), from)
            .map_err(|e| format!("发送 REPLY 失败: {e}"))?;
        if reply.is_reject() {
            last_err = Some("本机已关闭远程控制".into());
            continue;
        }

        let Some((auth_pkt, from2)) = tx.recv_raw_from(3000) else {
            last_err = Some("控制端没有回 AUTH".into());
            continue;
        };
        if from2 != from {
            last_err = Some("AUTH 来源地址不一致".into());
            continue;
        }
        let (resp, outcome) = hh.on_auth(&auth_pkt);
        match outcome {
            Ok(o) => {
                if o.newly_paired {
                    // 首次配对必须由本机用户确认（见 host_handshake 的说明）
                    let peer_id = rd_core::identity::format_id(&o.peer_pubkey);
                    if !confirm(&peer_id, &from.to_string()) {
                        tx.send_raw_to(&encode_fail("本机用户拒绝了这次授权"), from)
                            .map_err(|e| format!("发送结果失败: {e}"))?;
                        last_err = Some("本机用户拒绝了这次授权".into());
                        continue;
                    }
                    let _ = trust.add(o.peer_pubkey, "配对设备", Permission::Control, now_secs());
                    let _ = trust.save();
                }
                tx.send_raw_to(&resp, from).map_err(|e| format!("发送结果失败: {e}"))?;
                return Ok((Arc::new(o.session), from));
            }
            Err(e) => {
                tx.send_raw_to(&resp, from).map_err(|e| format!("发送结果失败: {e}"))?;
                last_err = Some(e.to_string());
                continue;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| "等待控制端超时（5 分钟无人连接）".into()))
}

/// 控制端：从自己绑定的端口主动向被控端发起握手。
///
/// 复用接收端的 socket，这样握手完成后同一个端口就能直接收流。
pub fn client_handshake_on_receiver(
    rx: &mut rd_net::UdpReceiver,
    peer: std::net::SocketAddr,
    id: &Identity,
    code: Option<String>,
) -> Result<Arc<Session>, String> {
    let mut ch = ClientHandshake::new(id, code).map_err(|e| e.to_string())?;
    let hello = ch.hello();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        rx.send_raw_to(&hello, peer)
            .map_err(|e| format!("发送 HELLO 失败: {e}"))?;
        let round = Instant::now() + Duration::from_millis(1200);
        let mut sent_auth = false;
        while Instant::now() < round {
            let Some((pkt, from)) = rx.recv_raw(200) else {
                continue;
            };
            if from != peer && !sent_auth {
                continue;
            }
            if sent_auth {
                // 等 OK
                match ch.on_ok(&pkt) {
                    Ok(s) => return Ok(Arc::new(s)),
                    Err(e) => return Err(format!("握手被拒绝: {e}")),
                }
            }
            let Ok(auth) = ch.on_reply(&pkt) else {
                continue;
            };
            rx.send_raw_to(&auth, peer)
                .map_err(|e| format!("发送 AUTH 失败: {e}"))?;
            sent_auth = true;
        }
    }
    Err("握手超时：对方没有响应（地址错了？对方没开 --host？）".into())
}