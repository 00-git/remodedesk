//! 九位识别码：8 位有效数字 + 1 位 Luhn 校验位。
//!
//! 识别码由公钥派生（见 `identity::format_id`），用户之间靠口头或复制传递，
//! 打错一位很常见。校验位让这类手误在输入阶段就被拦下，而不是等连接超时
//! 之后再猜"是不是对方没开机"。
//!
//! 校验位只拦手误，**不是安全边界**：码只有约 27 位熵，可被枚举，
//! 认证仍然靠配对码 / 已授权设备公钥 / 临时验证码（见 issue #31）。

use sha2::{Digest, Sha256};

/// 有效数字位数（不含校验位）
pub const PAYLOAD_DIGITS: usize = 8;
/// 识别码总位数
pub const CODE_DIGITS: usize = 9;

/// 派生域，改动会让所有识别码变化
const DOMAIN: &[u8] = b"remodedesk-device-id-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeError {
    /// 一个数字都没有
    Empty,
    /// 数字不足九位
    TooShort(usize),
    /// 数字超过九位
    TooLong(usize),
    /// 含有既不是数字也不是分隔符的字符
    NotDigit(char),
    /// 校验位不匹配（通常是打错了一位）
    CheckDigit,
}

impl std::fmt::Display for CodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CodeError::Empty => write!(f, "请输入九位识别码"),
            CodeError::TooShort(n) => write!(f, "识别码是九位，你只输入了 {n} 位"),
            CodeError::TooLong(n) => write!(f, "识别码是九位，你输入了 {n} 位"),
            CodeError::NotDigit(c) => write!(f, "识别码里不能有「{c}」"),
            CodeError::CheckDigit => write!(f, "识别码最后一位不对，可能打错了"),
        }
    }
}

impl std::error::Error for CodeError {}

/// 九位识别码
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code {
    digits: [u8; CODE_DIGITS],
}

impl Code {
    /// 由公钥派生（与 `identity::format_id` 同一算法）
    pub fn from_pubkey(pubkey: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update(pubkey);
        let digest = h.finalize();
        let mut n: u64 = 0;
        for b in &digest[..8] {
            n = (n << 8) | *b as u64;
        }
        let value = n % 10u64.pow(PAYLOAD_DIGITS as u32);

        let mut digits = [0u8; CODE_DIGITS];
        for (i, b) in format!("{value:0width$}", width = PAYLOAD_DIGITS).bytes().enumerate() {
            digits[i] = b - b'0';
        }
        digits[PAYLOAD_DIGITS] = luhn_check_digit(&digits[..PAYLOAD_DIGITS]);
        Self { digits }
    }

    /// 解析用户输入：容忍空格、连字符和全角数字
    pub fn parse(text: &str) -> Result<Self, CodeError> {
        let mut digits = Vec::with_capacity(CODE_DIGITS);
        for c in text.chars() {
            match digit_of(c) {
                Some(d) => digits.push(d),
                None if is_separator(c) => {}
                None => return Err(CodeError::NotDigit(c)),
            }
        }
        match digits.len() {
            0 => return Err(CodeError::Empty),
            n if n < CODE_DIGITS => return Err(CodeError::TooShort(n)),
            n if n > CODE_DIGITS => return Err(CodeError::TooLong(n)),
            _ => {}
        }
        let mut out = [0u8; CODE_DIGITS];
        out.copy_from_slice(&digits);
        if !luhn_valid(&out) {
            return Err(CodeError::CheckDigit);
        }
        Ok(Self { digits: out })
    }

    /// 九个数字，不带分隔符（命令行/存储用）
    pub fn digits(&self) -> String {
        self.digits.iter().map(|d| (b'0' + d) as char).collect()
    }

    /// 分组显示：`123 456 789`
    pub fn format(&self) -> String {
        let s = self.digits();
        format!("{} {} {}", &s[0..3], &s[3..6], &s[6..9])
    }

    /// 这个码是否属于该公钥
    pub fn matches_pubkey(&self, pubkey: &[u8; 32]) -> bool {
        *self == Self::from_pubkey(pubkey)
    }
}

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.format())
    }
}

/// 全角数字也认
fn digit_of(c: char) -> Option<u8> {
    match c {
        '0'..='9' => Some(c as u8 - b'0'),
        '\u{FF10}'..='\u{FF19}' => Some((c as u32 - 0xFF10) as u8),
        _ => None,
    }
}

fn is_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '-' | '\u{FF0D}' | '.')
}

/// 给定有效数字，算出应附在末尾的 Luhn 校验位
fn luhn_check_digit(payload: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (i, &d) in payload.iter().rev().enumerate() {
        // 校验位占据末位，所以有效数字从最右开始就处于"加倍"的位置
        let mut v = d as u32;
        if i % 2 == 0 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    ((10 - (sum % 10)) % 10) as u8
}

/// 校验位在最末位的 Luhn 校验
fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, &d) in digits.iter().rev().enumerate() {
        let mut v = d as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(digits: &str) -> Code {
        let mut out = [0u8; CODE_DIGITS];
        for (i, b) in digits.bytes().enumerate() {
            out[i] = b - b'0';
        }
        Code { digits: out }
    }

    #[test]
    fn luhn_fixed_vectors() {
        // 12345678 → 校验位 2；全零 → 校验位 0
        assert_eq!(luhn_check_digit(&[1, 2, 3, 4, 5, 6, 7, 8]), 2);
        assert_eq!(luhn_check_digit(&[0; 8]), 0);
        assert!(luhn_valid(&[1, 2, 3, 4, 5, 6, 7, 8, 2]));
        assert!(luhn_valid(&[0; 9]));
        assert!(!luhn_valid(&[1, 2, 3, 4, 5, 6, 7, 8, 3]));
    }

    #[test]
    fn derived_code_is_nine_digits_and_valid() {
        for seed in [0u8, 1, 7, 42, 255] {
            let c = Code::from_pubkey(&[seed; 32]);
            let d = c.digits();
            assert_eq!(d.len(), CODE_DIGITS);
            assert!(d.chars().all(|ch| ch.is_ascii_digit()));
            assert_eq!(c.format(), format!("{} {} {}", &d[0..3], &d[3..6], &d[6..9]));
        }
    }

    #[test]
    fn derivations_differ() {
        assert_ne!(Code::from_pubkey(&[1; 32]), Code::from_pubkey(&[2; 32]));
    }

    #[test]
    fn parse_tolerates_formatting() {
        let want = code("123456782");
        assert_eq!(Code::parse("123456782").unwrap(), want);
        assert_eq!(Code::parse("123 456 782").unwrap(), want);
        assert_eq!(Code::parse("123-456-782").unwrap(), want);
        assert_eq!(Code::parse(" 123\t456 782 ").unwrap(), want);
        assert_eq!(Code::parse("１２３４５６７８２").unwrap(), want);
    }

    #[test]
    fn parse_rejects_length_errors() {
        assert_eq!(Code::parse(""), Err(CodeError::Empty));
        assert_eq!(Code::parse("   "), Err(CodeError::Empty));
        assert_eq!(Code::parse("12345678"), Err(CodeError::TooShort(8)));
        assert_eq!(Code::parse("1234567820"), Err(CodeError::TooLong(10)));
    }

    #[test]
    fn parse_rejects_bad_check_digit() {
        // 把最后一位改掉就是最常见的手误
        assert_eq!(Code::parse("123456783"), Err(CodeError::CheckDigit));
        // 中间打错也一样能抓到
        assert_eq!(Code::parse("124456782"), Err(CodeError::CheckDigit));
    }

    #[test]
    fn parse_rejects_letters() {
        assert_eq!(Code::parse("12345A782"), Err(CodeError::NotDigit('A')));
    }

    #[test]
    fn pubkey_roundtrip() {
        let pk = [9u8; 32];
        let c = Code::from_pubkey(&pk);
        assert!(c.matches_pubkey(&pk));
        assert_eq!(Code::parse(&c.format()).unwrap(), c);
        assert!(!c.matches_pubkey(&[8u8; 32]));
    }
}
