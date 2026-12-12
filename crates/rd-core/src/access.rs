//! 授权配置
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::trust::Permission;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CodeMode {
    /// 临时验证码：用成功一次就轮换
    Temp,
    /// 固定验证码：用户自己设定
    Fixed,
}

impl Default for CodeMode {
    fn default() -> Self {
        CodeMode::Temp
    }
}

/// 密码验证器的**数据**（计算与校验在 #37）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordEntry {
    /// 算法标识，目前只有 `pbkdf2-sha256`
    #[serde(default = "default_alg")]
    pub alg: String,
    #[serde(default)]
    pub iterations: u32,
    /// 盐（hex）
    #[serde(default)]
    pub salt: String,
    /// 派生值（hex）
    #[serde(default)]
    pub hash: String,
}

fn default_alg() -> String {
    "pbkdf2-sha256".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedDevice {
    /// 九位识别码（不带空格，展示用）
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// 公钥（64 位 hex）
    pub pk: String,
    /// 添加时间（Unix 秒）
    #[serde(default)]
    pub added: u64,
    #[serde(default = "default_permission")]
    pub permission: Permission,
    /// `true` = 靠临时验证码进来的协助设备
    #[serde(default)]
    pub assist: bool,
}

fn default_permission() -> Permission {
    Permission::Control
}

impl PairedDevice {
    /// 公钥解回字节；文件被手工改坏时返回 None（调用方跳过这台设备）
    pub fn pubkey_bytes(&self) -> Option<[u8; 32]> {
        let raw = unhex(&self.pk)?;
        if raw.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Some(out)
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessConfig {
    /// 总开关：关闭后已配对设备也连不上
    #[serde(default = "default_true")]
    pub allow_control: bool,
    /// 他人协助开关：关闭时陌生人即使拿到验证码也进不来
    #[serde(default)]
    pub allow_assist: bool,
    #[serde(default)]
    pub code_mode: CodeMode,
    #[serde(default)]
    pub temp_code: Option<String>,
    #[serde(default)]
    pub fixed_code: Option<String>,
    /// 验证码协助进来的设备默认权限（单台可在 `paired` 里覆盖）
    #[serde(default = "default_assist_permission")]
    pub assist_permission: Permission,
    #[serde(default)]
    pub paired: Vec<PairedDevice>,
    #[serde(default)]
    pub password: Option<PasswordEntry>,
    /// 上次保存时对 `paired` 的摘要；用于发现外部改动
    #[serde(default)]
    pub paired_digest: String,
    /// 运行时标记：本次加载时发现配对表与摘要不符（不写入文件）
    #[serde(skip)]
    pub edited_externally: bool,
}

fn default_assist_permission() -> Permission {
    Permission::ViewOnly
}

impl AccessConfig {
    /// 全新安装：允许被控，但协助关闭
    pub fn fresh() -> Self {
        Self {
            allow_control: true,
            allow_assist: false,
            code_mode: CodeMode::Temp,
            temp_code: None,
            fixed_code: None,
            assist_permission: Permission::ViewOnly,
            paired: Vec::new(),
            password: None,
            paired_digest: String::new(),
            edited_externally: false,
        }
    }

    /// 配置损坏时的兜底：什么都不允许
    pub fn deny_all() -> Self {
        Self {
            allow_control: false,
            allow_assist: false,
            ..Self::fresh()
        }
    }

    /// 读取默认位置；文件不存在时尝试从旧版 `trusted.txt` 迁移
    pub fn load() -> Self {
        match crate::access_path() {
            Some(p) => Self::load_from(&p),
            None => Self::deny_all(),
        }
    }

    pub fn load_from(path: &Path) -> Self {
        if path.exists() {
            let Ok(text) = std::fs::read_to_string(path) else {
                return Self::deny_all();
            };
            return match serde_json::from_str::<Self>(&text) {
                Ok(cfg) => cfg.check_digest(),
                Err(_) => Self::deny_all(),
            };
        }

        // 新文件不存在：同目录有旧格式就迁移，否则按全新安装处理
        let legacy = path
            .parent()
            .map(|d| d.join("trusted.txt"))
            .filter(|p| p.exists());
        match legacy {
            Some(legacy) => {
                let cfg = Self::migrate_from_trust(&legacy);
                // 迁移失败也不能丢掉旧文件，用户还能手工救
                let _ = cfg.save_to(path);
                cfg.check_digest()
            }
            None => Self::fresh(),
        }
    }

    /// 从 `trusted.txt`（TSV）导入：权限、备注、添加时间原样保留
    pub fn migrate_from_trust(legacy: &Path) -> Self {
        let text = std::fs::read_to_string(legacy).unwrap_or_default();
        let store = crate::trust::TrustStore::parse(&text);
        let mut cfg = Self::fresh();
        for d in store.list() {
            cfg.paired.push(PairedDevice {
                id: crate::identity::format_id(&d.pubkey).replace(' ', ""),
                name: d.name.clone(),
                pk: hex(&d.pubkey),
                added: d.added_at,
                permission: d.permission,
                assist: false,
            });
        }
        cfg
    }

    /// 原子写：先写同目录临时文件，再 rename 覆盖
    pub fn save(&self) -> Result<(), String> {
        let path = crate::access_path().ok_or("找不到用户目录")?;
        self.save_to(&path)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let mut out = self.clone();
        out.edited_externally = false;
        out.paired_digest = out.compute_digest();

        let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
        let tmp = tmp_path(path);
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| format!("写入失败: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("替换失败: {e}")
        })
    }

    fn check_digest(mut self) -> Self {
        if !self.paired_digest.is_empty() && self.paired_digest != self.compute_digest() {
            self.edited_externally = true;
        }
        self
    }

    /// 配对表的规范化摘要：按公钥排序后拼接，只用于发现改动
    pub fn compute_digest(&self) -> String {
        let mut rows: Vec<String> = self
            .paired
            .iter()
            .map(|d| {
                format!(
                    "{}\t{}\t{}\t{}\t{}",
                    d.pk,
                    d.id,
                    d.permission.as_str(),
                    d.added,
                    d.assist
                )
            })
            .collect();
        rows.sort();
        let mut h = Sha256::new();
        for r in rows {
            h.update(r.as_bytes());
            h.update(b"\n");
        }
        hex(&h.finalize())
    }

    pub fn is_empty(&self) -> bool {
        self.paired.is_empty()
    }

    /// 轮换临时验证码（6 位，密码学随机）
    pub fn rotate_temp(&mut self) -> Result<String, String> {
        let code = random_code()?;
        self.temp_code = Some(code.clone());
        Ok(code)
    }

    /// 转成握手策略：协助关闭时不提供任何码
    pub fn host_policy(&self) -> crate::handshake::HostPolicy {
        let mut codes = Vec::new();
        if self.allow_assist {
            match self.code_mode {
                CodeMode::Temp => {
                    if let Some(c) = &self.temp_code {
                        codes.push(crate::handshake::CodeSpec {
                            kind: crate::handshake::CodeKind::Temp,
                            code: c.clone(),
                        });
                    }
                }
                CodeMode::Fixed => {
                    if let Some(c) = &self.fixed_code {
                        codes.push(crate::handshake::CodeSpec {
                            kind: crate::handshake::CodeKind::Fixed,
                            code: c.clone(),
                        });
                    }
                }
            }
        }
        crate::handshake::HostPolicy {
            allow_control: self.allow_control,
            codes,
            trusted: self.paired.clone(),
        }
    }

    /// 记录一台靠验证码进来的协助设备，权限取 `assist_permission`
    pub fn record_assist(&mut self, peer: &[u8; 32], now: u64) -> bool {
        let perm = self.assist_permission;
        self.add(peer, "协助设备", perm, true, now)
    }

    pub fn find(&self, pk: &[u8; 32]) -> Option<&PairedDevice> {
        let want = hex(pk);
        self.paired.iter().find(|d| d.pk.eq_ignore_ascii_case(&want))
    }

    pub fn remove_by_id(&mut self, digits: &str) -> bool {
        let want: String = digits.chars().filter(|c| c.is_ascii_digit()).collect();
        let before = self.paired.len();
        self.paired.retain(|d| {
            d.id.chars().filter(|c| c.is_ascii_digit()).collect::<String>() != want
        });
        self.paired.len() != before
    }

    /// 新增或更新一台设备；`true` 表示是新加的
    pub fn add(
        &mut self,
        pk: &[u8; 32],
        name: &str,
        permission: Permission,
        assist: bool,
        now: u64,
    ) -> bool {
        let id = crate::identity::format_id(pk).replace(' ', "");
        if let Some(d) = self.paired.iter_mut().find(|d| d.id == id) {
            d.permission = permission;
            d.assist = assist;
            if !name.is_empty() {
                d.name = name.to_string();
            }
            return false;
        }
        self.paired.push(PairedDevice {
            id,
            name: if name.is_empty() {
                "未命名设备".to_string()
            } else {
                name.to_string()
            },
            pk: hex(pk),
            added: now,
            permission,
            assist,
        });
        true
    }
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

/// 6 位密码学随机验证码
fn random_code() -> Result<String, String> {
    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).map_err(|e| format!("生成验证码失败: {e}"))?;
    Ok(format!("{:06}", u32::from_le_bytes(b) % 1_000_000))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "rd-access-test-{tag}-{}",
            std::process::id() as u64 + std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u64)
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn key(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn save_then_load_roundtrip() {
        let dir = tmpdir("roundtrip");
        let path = dir.join("access.json");
        let mut cfg = AccessConfig::fresh();
        cfg.allow_assist = true;
        cfg.temp_code = Some("482913".into());
        assert!(cfg.add(&key(1), "办公室", Permission::Control, false, 100));
        cfg.save_to(&path).unwrap();

        let back = AccessConfig::load_from(&path);
        assert!(back.allow_assist);
        assert_eq!(back.temp_code.as_deref(), Some("482913"));
        assert_eq!(back.paired.len(), 1);
        assert_eq!(back.paired[0].name, "办公室");
        assert!(!back.edited_externally);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn unknown_fields_are_tolerated() {
        let dir = tmpdir("unknown");
        let path = dir.join("access.json");
        std::fs::write(
            &path,
            r#"{"allow_control":true,"allow_assist":true,"future_field":42,"paired":[]}"#,
        )
        .unwrap();
        let cfg = AccessConfig::load_from(&path);
        assert!(cfg.allow_control);
        assert!(cfg.allow_assist);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn broken_json_denies_everything() {
        let dir = tmpdir("broken");
        let path = dir.join("access.json");
        std::fs::write(&path, "{ this is not json").unwrap();
        let cfg = AccessConfig::load_from(&path);
        assert!(!cfg.allow_control);
        assert!(!cfg.allow_assist);
        assert!(cfg.is_empty());
        // 坏文件不能被覆盖
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ this is not json");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn missing_file_is_fresh_config() {
        let dir = tmpdir("missing");
        let cfg = AccessConfig::load_from(&dir.join("access.json"));
        assert!(cfg.allow_control);
        assert!(!cfg.allow_assist);
        assert_eq!(cfg.code_mode, CodeMode::Temp);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn migrates_legacy_trust_file() {
        let dir = tmpdir("migrate");
        let access = dir.join("access.json");
        let mut legacy = crate::trust::TrustStore::default();
        legacy.add(key(2), "家里的台式", Permission::Full, 200);
        std::fs::write(dir.join("trusted.txt"), legacy.to_text()).unwrap();

        let cfg = AccessConfig::load_from(&access);
        assert_eq!(cfg.paired.len(), 1);
        assert_eq!(cfg.paired[0].name, "家里的台式");
        assert_eq!(cfg.paired[0].permission, Permission::Full);
        assert_eq!(cfg.paired[0].added, 200);
        assert!(!cfg.paired[0].assist);
        assert!(access.exists(), "迁移后应写出 access.json");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn external_edit_is_detected() {
        let dir = tmpdir("edit");
        let path = dir.join("access.json");
        let mut cfg = AccessConfig::fresh();
        cfg.add(&key(3), "A", Permission::Control, false, 1);
        cfg.save_to(&path).unwrap();

        // 模拟用户手工往配对表里塞了一台设备
        let text = std::fs::read_to_string(&path).unwrap();
        let injected = text.replacen(
            "\"paired\": [",
            "\"paired\": [ { \"pk\": \"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\", \"id\": \"999999999\" },",
            1,
        );
        assert_ne!(text, injected, "注入必须改变了文件内容");
        std::fs::write(&path, &injected).unwrap();

        let back = AccessConfig::load_from(&path);
        assert_eq!(back.paired.len(), 2);
        assert!(back.edited_externally, "外部改动必须被发现");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn no_tmp_file_left_behind() {
        let dir = tmpdir("tmpfile");
        let path = dir.join("access.json");
        AccessConfig::fresh().save_to(&path).unwrap();
        assert!(!dir.join("access.json.tmp").exists());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn add_is_idempotent_and_remove_by_id() {
        let mut cfg = AccessConfig::fresh();
        assert!(cfg.add(&key(4), "A", Permission::Control, false, 1));
        assert!(!cfg.add(&key(4), "B", Permission::ViewOnly, true, 2));
        assert_eq!(cfg.paired.len(), 1);
        assert_eq!(cfg.paired[0].permission, Permission::ViewOnly);
        assert!(cfg.paired[0].assist);
        let id = crate::identity::format_id(&key(4)).replace(' ', "");
        assert!(cfg.remove_by_id(&id));
        assert!(cfg.is_empty());
    }

    #[test]
    fn permission_serializes_to_short_names() {
        let d = PairedDevice {
            id: "1".into(),
            name: "n".into(),
            pk: "ab".into(),
            added: 0,
            permission: Permission::ViewOnly,
            assist: false,
        };
        let j = serde_json::to_string(&d).unwrap();
        assert!(j.contains("\"permission\":\"view\""));
        let back: PairedDevice = serde_json::from_str(&j).unwrap();
        assert_eq!(back.permission, Permission::ViewOnly);
    }

    #[test]
    fn policy_has_no_codes_when_assist_disabled() {
        let mut cfg = AccessConfig::fresh();
        cfg.allow_assist = false;
        cfg.temp_code = Some("123456".into());
        let p = cfg.host_policy();
        assert!(p.allow_control);
        assert!(p.codes.is_empty(), "协助关闭时不应给出任何码");
    }

    #[test]
    fn policy_exposes_temp_or_fixed_code() {
        let mut cfg = AccessConfig::fresh();
        cfg.allow_assist = true;
        cfg.temp_code = Some("123456".into());
        let p = cfg.host_policy();
        assert_eq!(p.codes.len(), 1);
        assert_eq!(p.codes[0].kind, crate::handshake::CodeKind::Temp);
        assert_eq!(p.codes[0].code, "123456");

        cfg.code_mode = CodeMode::Fixed;
        cfg.fixed_code = Some("654321".into());
        let p = cfg.host_policy();
        assert_eq!(p.codes.len(), 1);
        assert_eq!(p.codes[0].kind, crate::handshake::CodeKind::Fixed);
        assert_eq!(p.codes[0].code, "654321");
    }

    #[test]
    fn policy_passes_total_switch_through() {
        let mut cfg = AccessConfig::fresh();
        cfg.allow_control = false;
        assert!(!cfg.host_policy().allow_control);
        cfg.allow_control = true;
        assert!(cfg.host_policy().allow_control);
    }

    #[test]
    fn rotate_temp_changes_code() {
        let mut cfg = AccessConfig::fresh();
        cfg.temp_code = Some("111111".into());
        let code = cfg.rotate_temp().unwrap();
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
        assert_ne!(cfg.temp_code.as_deref(), Some("111111"));
        let again = cfg.rotate_temp().unwrap();
        assert_ne!(again, code);
    }

    #[test]
    fn assist_device_gets_configured_permission() {
        let mut cfg = AccessConfig::fresh();
        cfg.assist_permission = Permission::ViewOnly;
        assert!(cfg.record_assist(&key(9), 5));
        assert_eq!(cfg.paired[0].permission, Permission::ViewOnly);
        assert!(cfg.paired[0].assist);
    }
}
