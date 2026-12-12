//! 群组密钥（#12）：拥有同一把密钥的设备视为"同一账户"，无需账号服务器。

use std::path::PathBuf;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

const NONCE_LEN: usize = 12;

#[derive(Clone)]
pub struct GroupKey([u8; 32]);

impl GroupKey {
    pub fn generate() -> Result<Self, String> {
        let mut k = [0u8; 32];
        getrandom::getrandom(&mut k).map_err(|e| format!("生成群组密钥失败: {e}"))?;
        Ok(Self(k))
    }

    pub fn from_bytes(k: [u8; 32]) -> Self {
        Self(k)
    }

    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.len() != 64 {
            return Err("群组密钥应为 64 位十六进制".into());
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "不是合法十六进制")?;
        }
        Ok(Self(out))
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 加密（随机 nonce 前置）
    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.0));
        let mut nonce = [0u8; NONCE_LEN];
        if getrandom::getrandom(&mut nonce).is_err() {
            return Vec::new();
        }
        match cipher.encrypt(Nonce::from_slice(&nonce), plain) {
            Ok(ct) => {
                let mut out = nonce.to_vec();
                out.extend_from_slice(&ct);
                out
            }
            Err(_) => Vec::new(),
        }
    }

    pub fn open(&self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() <= NONCE_LEN {
            return None;
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.0));
        cipher
            .decrypt(Nonce::from_slice(&data[..NONCE_LEN]), &data[NONCE_LEN..])
            .ok()
    }

    pub fn load() -> Option<Self> {
        let path = path()?;
        Self::from_hex(&std::fs::read_to_string(path).ok()?).ok()
    }

    pub fn load_or_create() -> Result<Self, String> {
        if let Some(k) = Self::load() {
            return Ok(k);
        }
        let k = Self::generate()?;
        k.save()?;
        Ok(k)
    }

    pub fn save(&self) -> Result<(), String> {
        let path = path().ok_or("找不到用户目录")?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(&path, self.to_hex()).map_err(|e| format!("写入失败: {e}"))
    }
}

pub fn path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))?;
    Some(base.join("remodedesk").join("group.key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let k = GroupKey([7u8; 32]);
        let ct = k.seal(b"device list");
        assert!(ct.len() > 12);
        assert_eq!(k.open(&ct).unwrap(), b"device list");
    }

    #[test]
    fn wrong_key_cannot_open() {
        let a = GroupKey([1u8; 32]);
        let b = GroupKey([2u8; 32]);
        assert!(b.open(&a.seal(b"x")).is_none());
    }

    #[test]
    fn hex_roundtrip() {
        let k = GroupKey([9u8; 32]);
        assert_eq!(GroupKey::from_hex(&k.to_hex()).unwrap().bytes(), k.bytes());
        assert!(GroupKey::from_hex("zz").is_err());
    }

    #[test]
    fn nonce_differs_per_call() {
        let k = GroupKey([3u8; 32]);
        assert_ne!(k.seal(b"same"), k.seal(b"same"));
    }
}
