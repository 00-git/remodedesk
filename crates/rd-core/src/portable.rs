//! 可携带身份（#13）：把身份种子加密后放进 U 盘，插到别的机器上即可导入。
//!
//! 格式：`RDUSB1` + salt(16) + nonce(12) + ChaCha20-Poly1305 密文(seed)。
//! 密码用 PBKDF2-HMAC-SHA256 派生，迭代次数比本地口令低（U 盘场景要求可接受的速度）。
//!
//! 注意：U 盘丢了就等于种子泄露，所以必须设密码；文件本身不含任何明文身份。

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use sha2::Sha256;

pub const MAGIC: &[u8] = b"RDUSB1";
/// U 盘文件建议名
pub const FILE_NAME: &str = "remodedesk.id";
/// 迭代次数：便携介质上导入要快，10 万次约 50ms
pub const ITERATIONS: u32 = 100_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

fn derive(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ITERATIONS, &mut key);
    key
}

pub fn encode(seed: &[u8; 32], password: &str) -> Result<Vec<u8>, String> {
    if password.len() < 6 {
        return Err("U 盘密码至少 6 位".into());
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let key = derive(password, &salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), seed.as_slice())
        .map_err(|_| "加密失败".to_string())?;

    let mut out = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decode(data: &[u8], password: &str) -> Result<[u8; 32], String> {
    let head = MAGIC.len();
    if data.len() < head + SALT_LEN + NONCE_LEN + 16 || &data[..head] != MAGIC {
        return Err("不是可携带身份文件".into());
    }
    let salt = &data[head..head + SALT_LEN];
    let nonce = &data[head + SALT_LEN..head + SALT_LEN + NONCE_LEN];
    let ct = &data[head + SALT_LEN + NONCE_LEN..];
    let key = derive(password, salt);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| "密码不对或文件损坏".to_string())?;
    if plain.len() != 32 {
        return Err("身份数据长度不对".into());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&plain);
    Ok(seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let seed = [7u8; 32];
        let file = encode(&seed, "usbpass1").unwrap();
        assert_eq!(&file[..MAGIC.len()], MAGIC);
        assert_eq!(decode(&file, "usbpass1").unwrap(), seed);
    }

    #[test]
    fn wrong_password_fails() {
        let file = encode(&[1u8; 32], "usbpass1").unwrap();
        assert!(decode(&file, "usbpass2").is_err());
    }

    #[test]
    fn tampered_file_fails() {
        let mut file = encode(&[2u8; 32], "usbpass1").unwrap();
        let last = file.len() - 1;
        file[last] ^= 0xff;
        assert!(decode(&file, "usbpass1").is_err());
    }

    #[test]
    fn plaintext_seed_is_not_in_file() {
        let seed = [0xABu8; 32];
        let file = encode(&seed, "usbpass1").unwrap();
        assert!(!file.windows(32).any(|w| w == seed), "文件里不应出现明文种子");
    }

    #[test]
    fn short_password_rejected() {
        assert!(encode(&[0u8; 32], "123").is_err());
    }
}
