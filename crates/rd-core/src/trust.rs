//! 已授权设备列表（对应 issue #9 的 authorized_keys）。
//!
//! 配对成功后，被控端把这台控制端的公钥记下来；之后控制端用一个挑战签名就能连，
//! 不需要每次输入密码。
//!
//! 存储为纯文本，一行一台设备（`\t` 分隔），方便用户直接查看、备份和 grep：
//!
//! ```text
//! 公钥hex	权限	添加时间(秒)	备注名
//! ```
//!
//! 权限分三档，对应 UI 里的"仅查看 / 完整控制 / 完整控制 + 文件与剪贴板"。

use crate::identity::{format_id, id_matches};

/// 设备被授予的权限
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    /// 只能看，不能操作
    ViewOnly,
    /// 可以操作键鼠
    Control,
    /// 键鼠 + 文件传输 + 剪贴板同步
    Full,
}

impl Permission {
    pub fn as_str(&self) -> &'static str {
        match self {
            Permission::ViewOnly => "view",
            Permission::Control => "control",
            Permission::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "view" | "viewonly" => Some(Permission::ViewOnly),
            "control" => Some(Permission::Control),
            "full" => Some(Permission::Full),
            _ => None,
        }
    }

    pub fn allow_input(&self) -> bool {
        !matches!(self, Permission::ViewOnly)
    }

    pub fn allow_files(&self) -> bool {
        matches!(self, Permission::Full)
    }
}

#[derive(Debug, Clone)]
pub struct TrustedDevice {
    pub pubkey: [u8; 32],
    pub permission: Permission,
    pub added_at: u64,
    pub name: String,
}

impl TrustedDevice {
    /// 九位识别码（展示用）
    pub fn device_id(&self) -> String {
        format_id(&self.pubkey)
    }
}

#[derive(Debug, Default)]
pub struct TrustStore {
    entries: Vec<TrustedDevice>,
}

impl TrustStore {
    /// 从默认目录读取；文件不存在或损坏时返回空列表（不报错，避免影响启动）
    pub fn load() -> Self {
        match crate::trust_path() {
            Some(p) if p.exists() => match std::fs::read_to_string(&p) {
                Ok(text) => Self::parse(&text),
                Err(_) => Self::default(),
            },
            _ => Self::default(),
        }
    }

    pub fn parse(text: &str) -> Self {
        let mut entries = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let Some(pk_hex) = parts.next() else { continue };
            let Some(pk) = parse_key(pk_hex) else { continue };
            let perm = parts
                .next()
                .and_then(Permission::parse)
                .unwrap_or(Permission::Control);
            let added = parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let name = parts.next().unwrap_or("未命名设备").trim().to_string();
            entries.push(TrustedDevice {
                pubkey: pk,
                permission: perm,
                added_at: added,
                name,
            });
        }
        Self { entries }
    }

    pub fn to_text(&self) -> String {
        let mut s = String::from("# remodedesk 已授权设备（删掉某行 = 撤销该设备）\n");
        s.push_str("# 公钥hex\t权限(view|control|full)\t添加时间\t备注名\n");
        for e in &self.entries {
            let name = e.name.replace(['\t', '\n', '\r'], " ");
            s.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                hex(&e.pubkey),
                e.permission.as_str(),
                e.added_at,
                name
            ));
        }
        s
    }

    pub fn save(&self) -> Result<(), String> {
        let path = crate::trust_path().ok_or("找不到用户目录")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, self.to_text()).map_err(|e| format!("写入失败: {e}"))
    }

    pub fn list(&self) -> &[TrustedDevice] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn find(&self, pubkey: &[u8; 32]) -> Option<&TrustedDevice> {
        self.entries.iter().find(|e| &e.pubkey == pubkey)
    }

    pub fn is_trusted(&self, pubkey: &[u8; 32]) -> bool {
        self.find(pubkey).is_some()
    }

    /// 添加或更新（同一公钥再添加时更新权限和名字）
    pub fn add(
        &mut self,
        pubkey: [u8; 32],
        name: &str,
        permission: Permission,
        now: u64,
    ) -> bool {
        if let Some(e) = self.entries.iter_mut().find(|e| e.pubkey == pubkey) {
            e.permission = permission;
            if !name.is_empty() {
                e.name = name.to_string();
            }
            return false;
        }
        self.entries.push(TrustedDevice {
            pubkey,
            permission,
            added_at: now,
            name: if name.is_empty() {
                "未命名设备".to_string()
            } else {
                name.to_string()
            },
        });
        true
    }

    /// 按九位识别码撤销（返回是否删掉了东西）
    pub fn remove_by_id(&mut self, digits: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !id_matches(&e.pubkey, digits));
        self.entries.len() != before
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

fn parse_key(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return None;
    }
    let b = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = (b[i * 2] as char).to_digit(16)?;
        let lo = (b[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn roundtrip_text() {
        let mut s = TrustStore::default();
        s.add(key(1), "办公室 PC", Permission::Control, 100);
        s.add(key(2), "家里的台式", Permission::Full, 200);
        let text = s.to_text();
        let back = TrustStore::parse(&text);
        assert_eq!(back.list().len(), 2);
        let e = back.find(&key(2)).unwrap();
        assert_eq!(e.name, "家里的台式");
        assert_eq!(e.permission, Permission::Full);
        assert_eq!(e.added_at, 200);
    }

    #[test]
    fn add_is_idempotent_and_updates() {
        let mut s = TrustStore::default();
        assert!(s.add(key(3), "A", Permission::ViewOnly, 1));
        assert!(!s.add(key(3), "B", Permission::Full, 2));
        assert_eq!(s.list().len(), 1);
        let e = s.find(&key(3)).unwrap();
        assert_eq!(e.name, "B");
        assert_eq!(e.permission, Permission::Full);
    }

    #[test]
    fn remove_by_device_id() {
        let mut s = TrustStore::default();
        s.add(key(4), "x", Permission::Control, 1);
        let digits = format_id(&key(4)).replace(' ', "");
        assert!(s.remove_by_id(&digits));
        assert!(!s.remove_by_id(&digits));
        assert!(s.is_empty());
    }

    #[test]
    fn bad_lines_are_skipped() {
        let text = "垃圾行\n# 注释\n\ntoolong\tcontrol\t0\tx\n";
        let s = TrustStore::parse(text);
        assert!(s.is_empty());
    }

    #[test]
    fn permission_flags() {
        assert!(!Permission::ViewOnly.allow_input());
        assert!(Permission::Control.allow_input());
        assert!(!Permission::Control.allow_files());
        assert!(Permission::Full.allow_files());
    }

    #[test]
    fn name_with_tab_is_sanitized() {
        let mut s = TrustStore::default();
        s.add(key(5), "a\tb", Permission::Control, 1);
        let text = s.to_text();
        assert_eq!(TrustStore::parse(&text).list().len(), 1);
        assert!(!text.contains("a\tb"));
    }
}
