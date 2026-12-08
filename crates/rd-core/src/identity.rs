//! 设备身份：长期密钥、九位识别码、签名与验签。
//!
//! 设计要点（对应 issue #9）：
//!
//! - 身份 = 本机生成的一对 Ed25519 密钥，私钥只存在本机，不上传任何地方
//! - 识别码 = SHA-256(公钥) 取模 10^9，显示成 `123 456 789`
//!   —— 由公钥派生，改设备名、换目录都不会改变它
//! - 识别码只有约 30 位熵，**可以被枚举**，所以它只用来"找到设备"，
//!   真正的授权靠配对（6 位码）或已授权设备列表里的公钥
//!
//! 这套东西让"设备所有权"不需要任何账号服务器（见 issue #20）。

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// 身份文件头，方便以后换格式时识别版本
const FILE_MAGIC: &str = "RDID1";
/// 私钥种子长度
pub const SEED_LEN: usize = 32;

#[derive(Debug)]
pub enum IdentityError {
    Io(String),
    Format(String),
    Crypto(String),
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IdentityError::Io(e) => write!(f, "身份文件读写失败: {e}"),
            IdentityError::Format(e) => write!(f, "身份文件格式错误: {e}"),
            IdentityError::Crypto(e) => write!(f, "密钥错误: {e}"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// 本机身份
pub struct Identity {
    signing: SigningKey,
}

impl Identity {
    /// 生成一个新的随机身份
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = [0u8; SEED_LEN];
        getrandom::getrandom(&mut seed).map_err(|e| IdentityError::Crypto(e.to_string()))?;
        Ok(Self::from_seed(&seed))
    }

    /// 从种子恢复（种子就是私钥本体）
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    /// 读取身份；不存在就生成并保存
    pub fn load_or_create() -> Result<Self, IdentityError> {
        let path = default_path()?;
        if path.exists() {
            Self::load_from(&path)
        } else {
            let id = Self::generate()?;
            id.save_to(&path)?;
            Ok(id)
        }
    }

    pub fn load_from(path: &std::path::Path) -> Result<Self, IdentityError> {
        let text = std::fs::read_to_string(path).map_err(|e| IdentityError::Io(e.to_string()))?;
        Self::from_file_text(&text)
    }

    pub fn from_file_text(text: &str) -> Result<Self, IdentityError> {
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let head = lines.next().ok_or_else(|| IdentityError::Format("空文件".into()))?;
        if !head.starts_with(FILE_MAGIC) {
            return Err(IdentityError::Format(format!("缺少 {FILE_MAGIC} 头")));
        }
        let hex_line = lines.next().ok_or_else(|| IdentityError::Format("缺少种子行".into()))?;
        let hex_line = hex_line.trim();
        let bytes = hex_decode(hex_line).ok_or_else(|| IdentityError::Format("种子不是合法十六进制".into()))?;
        if bytes.len() != SEED_LEN {
            return Err(IdentityError::Format(format!("种子长度应为 {SEED_LEN} 字节，实际 {}", bytes.len())));
        }
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&bytes);
        Ok(Self::from_seed(&seed))
    }

    pub fn to_file_text(&self) -> String {
        format!("{FILE_MAGIC}\n{}\n", hex_encode(self.signing.as_bytes()))
    }

    pub fn save_to(&self, path: &std::path::Path) -> Result<(), IdentityError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| IdentityError::Io(e.to_string()))?;
        }
        std::fs::write(path, self.to_file_text()).map_err(|e| IdentityError::Io(e.to_string()))?;
        restrict_permissions(path);
        Ok(())
    }

    /// 种子（备份用，等价于私钥，切勿外泄）
    pub fn seed(&self) -> [u8; SEED_LEN] {
        *self.signing.as_bytes()
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// 九位识别码，带分组空格：`123 456 789`
    pub fn device_id(&self) -> String {
        format_id(&self.public_key())
    }

    /// 不带空格的九位数字，用于输入框/命令行
    pub fn device_id_digits(&self) -> String {
        format_id(&self.public_key()).replace(' ', "")
    }

    /// 公钥指纹（完整十六进制，用于 UI 详情与日志）
    pub fn fingerprint(&self) -> String {
        hex_encode(&self.public_key())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }
}

/// 由公钥算出九位识别码（任何设备都能算，用于校验公告是否属于这个码）
pub fn format_id(pubkey: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"remodedesk-device-id-v1");
    h.update(pubkey);
    let digest = h.finalize();
    // 取前 8 字节当大端整数，对 10^9 取模，保证九位
    let mut n: u64 = 0;
    for b in &digest[..8] {
        n = (n << 8) | *b as u64;
    }
    let id = n % 1_000_000_000;
    let s = format!("{id:09}");
    format!("{} {} {}", &s[0..3], &s[3..6], &s[6..9])
}

/// 校验一个公钥是否对应该识别码
pub fn id_matches(pubkey: &[u8; 32], digits: &str) -> bool {
    let want: String = digits.chars().filter(|c| c.is_ascii_digit()).collect();
    if want.len() != 9 {
        return false;
    }
    format_id(pubkey).replace(' ', "") == want
}

/// 验签
pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let Ok(s) = Signature::from_slice(sig) else {
        return false;
    };
    vk.verify(msg, &s).is_ok()
}

/// 身份文件路径（供 CLI/UI 显示与重置用）
pub fn identity_path() -> Result<std::path::PathBuf, IdentityError> {
    default_path()
}

fn default_path() -> Result<std::path::PathBuf, IdentityError> {
    let base = std::env::var_os("APPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(std::path::PathBuf::from))
        .ok_or_else(|| IdentityError::Io("找不到 APPDATA/HOME".into()))?;
    Ok(base.join("remodedesk").join("identity.key"))
}

#[cfg(windows)]
fn restrict_permissions(_path: &std::path::Path) {
    // Windows 上收紧 ACL 需要 icacls；文件本来就在用户目录下，
    // 其他用户默认读不到，交给安装器再做严格处理。
}

#[cfg(not(windows))]
fn restrict_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_is_stable_and_nine_digits() {
        let id = Identity::from_seed(&[7u8; 32]);
        assert_eq!(id.device_id(), format_id(&id.public_key()));
        let digits = id.device_id_digits();
        assert_eq!(digits.len(), 9);
        assert!(digits.chars().all(|c| c.is_ascii_digit()));
        let again = Identity::from_seed(&[7u8; 32]);
        assert_eq!(id.device_id(), again.device_id());
    }

    #[test]
    fn different_seeds_give_different_ids() {
        let a = Identity::from_seed(&[1u8; 32]);
        let b = Identity::from_seed(&[2u8; 32]);
        assert_ne!(a.public_key(), b.public_key());
        assert_ne!(a.device_id(), b.device_id());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let id = Identity::from_seed(&[9u8; 32]);
        let msg = b"hello remodedesk";
        let sig = id.sign(msg);
        assert!(verify(&id.public_key(), msg, &sig));
        assert!(!verify(&id.public_key(), b"tampered", &sig));
        let other = Identity::from_seed(&[3u8; 32]);
        assert!(!verify(&other.public_key(), msg, &sig));
    }

    #[test]
    fn file_roundtrip() {
        let id = Identity::from_seed(&[42u8; 32]);
        let text = id.to_file_text();
        let back = Identity::from_file_text(&text).expect("parse");
        assert_eq!(id.public_key(), back.public_key());
        assert_eq!(id.device_id(), back.device_id());
    }

    #[test]
    fn id_matches_checks_digits() {
        let id = Identity::from_seed(&[5u8; 32]);
        assert!(id_matches(&id.public_key(), &id.device_id_digits()));
        assert!(id_matches(&id.public_key(), &id.device_id()));
        assert!(!id_matches(&id.public_key(), "000000000"));
        assert!(!id_matches(&id.public_key(), "12345"));
    }

    #[test]
    fn hex_roundtrip() {
        let data = [0u8, 1, 15, 16, 255];
        assert_eq!(hex_encode(&data), "00010f10ff");
        assert_eq!(hex_decode("00010f10ff").unwrap(), data.to_vec());
        assert!(hex_decode("abc").is_none());
    }
}
