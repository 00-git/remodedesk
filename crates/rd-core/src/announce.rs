//! 公告载荷（#11）：用九位码派生的密钥加密「地址:端口」，放到 DHT 上。
//!
//! DHT 节点只看得到哈希与密文：看不到九位码，也看不到设备地址。
//! 只有知道码的人能解开，所以 DHT 上的爬虫没法批量收割设备地址。

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::group::GroupKey;

const KEY_INFO: &[u8] = b"remodedesk-announce-key-v1";
const TARGET_INFO: &[u8] = b"remodedesk-announce-target-v1";
pub const SALT: &[u8] = b"remodedesk-v1";

fn digits(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// 由九位码派生加密键
pub fn key_from_code(code: &str) -> GroupKey {
    let hk = Hkdf::<Sha256>::new(
        Some(SALT),
        format!("{}:{}", String::from_utf8_lossy(KEY_INFO), digits(code)).as_bytes(),
    );
    let mut out = [0u8; 32];
    hk.expand(&[], &mut out).expect("hkdf expand");
    GroupKey::from_bytes(out)
}

/// 公告放在 DHT 的哪个 id 附近（20 字节，与 BitTorrent node id 同宽）
pub fn target_id(code: &str) -> [u8; 20] {
    let mut hasher = Sha256::new();
    hasher.update(TARGET_INFO);
    hasher.update(digits(code).as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

/// 加密载荷（nonce 前置）
pub fn seal(code: &str, plain: &[u8]) -> Vec<u8> {
    key_from_code(code).seal(plain)
}

/// 解密载荷；码不对或数据被改都会返回 None
pub fn open(code: &str, data: &[u8]) -> Option<Vec<u8>> {
    key_from_code(code).open(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_needs_the_right_code() {
        let sealed = seal("123456782", b"203.0.113.7:9000");
        assert_eq!(
            open("123456782", &sealed).unwrap(),
            b"203.0.113.7:9000".to_vec()
        );
        assert!(open("123456783", &sealed).is_none(), "别的码解不开");
        assert!(open("123456782", &sealed[..sealed.len() - 1]).is_none(), "截断要失败");
    }

    #[test]
    fn same_code_same_key_different_plaintext() {
        let a = seal("123456782", b"a:1");
        let b = seal("123456782", b"a:1");
        assert_ne!(a, b, "nonce 必须随机");
        assert_eq!(open("123456782", &a).unwrap(), b"a:1".to_vec());
    }

    #[test]
    fn target_ignores_separators_and_is_stable() {
        assert_eq!(target_id("151 837 696"), target_id("151837696"));
        assert_ne!(target_id("151837696"), target_id("151837695"));
        assert_eq!(target_id("151837696").len(), 20);
    }
}
