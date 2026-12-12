//! 安全密码与安全事件（#37）。
//!
//! 密码只存 PBKDF2 派生值；事件追加到 `%APPDATA%\remodedesk\security.log`（JSONL），
//! 供启动提示与 `rd access events` 使用。完整的完整性通道在 Windows 事件日志（#40）。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::access::{AccessConfig, PasswordEntry};

/// 迭代次数：210k 在普通机器上约 100ms，够挡暴力但不影响交互
pub const PBKDF2_ITERATIONS: u32 = 210_000;
const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
/// 连续失败几次后锁定
pub const MAX_ATTEMPTS: u32 = 5;
/// 锁定时长（秒）
pub const LOCK_SECONDS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordCheck {
    Ok,
    Wrong,
    /// 还没设置过密码
    NotSet,
}

/// 生成盐并写入配置；调用方负责保存
pub fn set_password(cfg: &mut AccessConfig, password: &str) -> Result<(), String> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| format!("生成盐失败: {e}"))?;
    let mut key = [0u8; KEY_LEN];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut key);
    cfg.password = Some(PasswordEntry {
        alg: "pbkdf2-sha256".into(),
        iterations: PBKDF2_ITERATIONS,
        salt: hex(&salt),
        hash: hex(&key),
    });
    Ok(())
}

pub fn check_password(cfg: &AccessConfig, password: &str) -> PasswordCheck {
    let Some(entry) = cfg.password.as_ref() else {
        return PasswordCheck::NotSet;
    };
    let (Some(salt), Some(want)) = (unhex(&entry.salt), unhex(&entry.hash)) else {
        return PasswordCheck::Wrong;
    };
    if entry.iterations == 0 || want.len() != KEY_LEN {
        return PasswordCheck::Wrong;
    }
    let mut got = [0u8; KEY_LEN];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, entry.iterations, &mut got);
    if ct_eq(&got, &want) {
        PasswordCheck::Ok
    } else {
        PasswordCheck::Wrong
    }
}

/// 进程内失败计数与锁定
#[derive(Debug, Default)]
pub struct Lockout {
    failures: u32,
    locked_until: Option<std::time::Instant>,
}

impl Lockout {
    pub fn new() -> Self {
        Self::default()
    }

    /// 还在锁定中时返回剩余时间
    pub fn remaining(&mut self) -> Option<std::time::Duration> {
        let until = self.locked_until?;
        let now = std::time::Instant::now();
        if until > now {
            Some(until - now)
        } else {
            self.locked_until = None;
            self.failures = 0;
            None
        }
    }

    pub fn record_failure(&mut self) {
        self.failures += 1;
        if self.failures >= MAX_ATTEMPTS {
            self.locked_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(LOCK_SECONDS));
        }
    }

    pub fn record_success(&mut self) {
        self.failures = 0;
        self.locked_until = None;
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    PasswordSet,
    PasswordReset,
    ResetDenied,
    PairAdded,
    PairRemoved,
    SwitchesChanged,
    ExternalEdit,
}

impl EventKind {
    /// 需要用户在下次启动时确认的事件
    pub fn is_high_risk(&self) -> bool {
        matches!(
            self,
            EventKind::PasswordReset | EventKind::ResetDenied | EventKind::ExternalEdit
        )
    }

    pub fn label(&self) -> &'static str {
        match self {
            EventKind::PasswordSet => "设置密码",
            EventKind::PasswordReset => "重设密码",
            EventKind::ResetDenied => "重设被取消",
            EventKind::PairAdded => "新增配对",
            EventKind::PairRemoved => "撤销配对",
            EventKind::SwitchesChanged => "修改开关",
            EventKind::ExternalEdit => "配置被外部修改",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub ts: u64,
    pub kind: EventKind,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub acknowledged: bool,
}

#[derive(Debug, Clone)]
pub struct EventLog {
    path: PathBuf,
    events: Vec<Event>,
}

impl EventLog {
    pub fn load() -> Self {
        match crate::security_log_path() {
            Some(p) => Self::load_from(&p),
            None => Self::load_from(Path::new("security.log")),
        }
    }

    pub fn load_from(path: &Path) -> Self {
        let mut events = Vec::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                // 坏行跳过：日志损坏不能拖垮启动
                if let Ok(e) = serde_json::from_str::<Event>(line) {
                    events.push(e);
                }
            }
        }
        Self {
            path: path.to_path_buf(),
            events,
        }
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn next_seq(&self) -> u64 {
        self.events.iter().map(|e| e.seq).max().unwrap_or(0) + 1
    }

    /// 追加一条事件并落盘，返回序号
    pub fn append(&mut self, kind: EventKind, detail: &str, now: u64) -> Result<u64, String> {
        let seq = self.next_seq();
        self.events.push(Event {
            seq,
            ts: now,
            kind,
            detail: detail.to_string(),
            acknowledged: false,
        });
        self.save()?;
        Ok(seq)
    }

    /// 未确认的高危事件
    pub fn unread_high_risk(&self) -> Vec<&Event> {
        self.events
            .iter()
            .filter(|e| e.kind.is_high_risk() && !e.acknowledged)
            .collect()
    }

    /// 确认某条事件；确认动作本身也留痕（同一事件被替换为已确认）
    pub fn ack(&mut self, seq: u64) -> Result<bool, String> {
        let Some(e) = self.events.iter_mut().find(|e| e.seq == seq) else {
            return Ok(false);
        };
        e.acknowledged = true;
        self.save()?;
        Ok(true)
    }

    fn save(&self) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
        }
        let mut text = String::new();
        for e in &self.events {
            let line = serde_json::to_string(e).map_err(|e| e.to_string())?;
            text.push_str(&line);
            text.push('\n');
        }
        let tmp = self.path.with_extension("log.tmp");
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| format!("写入失败: {e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("替换失败: {e}")
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0x0f) as usize] as char);
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// 常数时间比较，避免按前缀泄漏信息
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "rd-sec-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn password_set_and_check() {
        let mut cfg = AccessConfig::fresh();
        assert_eq!(check_password(&cfg, "x"), PasswordCheck::NotSet);
        set_password(&mut cfg, "正确密码").unwrap();
        assert_eq!(check_password(&cfg, "正确密码"), PasswordCheck::Ok);
        assert_eq!(check_password(&cfg, "错误密码"), PasswordCheck::Wrong);
        // 盐和派生值都不是明文
        let e = cfg.password.as_ref().unwrap();
        assert_eq!(e.alg, "pbkdf2-sha256");
        assert_eq!(e.iterations, PBKDF2_ITERATIONS);
        assert_ne!(e.hash, "正确密码");
        assert_eq!(e.salt.len(), SALT_LEN * 2);
    }

    #[test]
    fn password_salt_is_random() {
        let mut a = AccessConfig::fresh();
        let mut b = AccessConfig::fresh();
        set_password(&mut a, "同上").unwrap();
        set_password(&mut b, "同上").unwrap();
        assert_ne!(a.password.unwrap().salt, b.password.unwrap().salt);
    }

    #[test]
    fn broken_password_entry_is_wrong() {
        let mut cfg = AccessConfig::fresh();
        cfg.password = Some(PasswordEntry {
            alg: "pbkdf2-sha256".into(),
            iterations: 210_000,
            salt: "zz".into(),
            hash: "zz".into(),
        });
        assert_eq!(check_password(&cfg, "x"), PasswordCheck::Wrong);
    }

    #[test]
    fn lockout_after_five_failures() {
        let mut l = Lockout::new();
        assert!(l.remaining().is_none());
        for _ in 0..MAX_ATTEMPTS {
            l.record_failure();
        }
        assert!(l.remaining().is_some(), "五次失败后应锁定");
        l.record_success();
        assert!(l.remaining().is_none());
        assert_eq!(l.failures(), 0);
    }

    #[test]
    fn events_append_and_reload() {
        let dir = tmpdir("events");
        let path = dir.join("security.log");
        let mut log = EventLog::load_from(&path);
        let s1 = log.append(EventKind::PairAdded, "123456782", 100).unwrap();
        let s2 = log.append(EventKind::PasswordSet, "", 101).unwrap();
        assert_eq!((s1, s2), (1, 2));

        let back = EventLog::load_from(&path);
        assert_eq!(back.events().len(), 2);
        assert_eq!(back.events()[1].kind, EventKind::PasswordSet);
        assert!(!back.events()[0].acknowledged);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn high_risk_events_need_ack() {
        let dir = tmpdir("ack");
        let path = dir.join("security.log");
        let mut log = EventLog::load_from(&path);
        log.append(EventKind::PairAdded, "", 1).unwrap();
        let seq = log.append(EventKind::PasswordReset, "elevated", 2).unwrap();
        log.append(EventKind::ExternalEdit, "", 3).unwrap();
        assert_eq!(log.unread_high_risk().len(), 2);

        assert!(log.ack(seq).unwrap());
        assert_eq!(log.unread_high_risk().len(), 1);
        assert!(!log.ack(999).unwrap());

        let back = EventLog::load_from(&path);
        assert!(back.events().iter().any(|e| e.seq == seq && e.acknowledged));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn corrupted_lines_are_skipped() {
        let dir = tmpdir("bad");
        let path = dir.join("security.log");
        std::fs::write(&path, "not json\n{\"seq\":2,\"ts\":1,\"kind\":\"pair_added\"}\n").unwrap();
        let log = EventLog::load_from(&path);
        assert_eq!(log.events().len(), 1);
        assert_eq!(log.events()[0].seq, 2);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn ct_eq_basics() {
        assert!(ct_eq(b"abcd", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abce"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
