//! 脱敏：按检测结果的字节区间做**等长**替换。
//!
//! 等长的意义：脱敏后的 CSV 列宽、JSON 结构、CRLF、引号语义全部不变，
//! 原程序可以直接解析脱敏副本；同时「脱敏后再扫一遍命中为 0」可被测试断言。
//!
//! 之所以敢在字节层直接替换：所有命中的字符集都是 ASCII 数字/字母，
//! 替换成 `*`（同样是单字节 ASCII），所以
//! * 不会切坏多字节字符（UTF-8 的汉字、GBK 的双字节都不会被碰到）；
//! * 不用重新序列化 CSV/JSON，引号与逗号语义天然保持。
//!
//! 这条前提由各检测器的正则保证（只匹配 `[0-9A-Za-z._%+-]` 与 `@`）。
//!
//! 性能上：`apply` 直接把掩码字节写进调用方的输出缓冲，
//! 不为每个命中新建 `String`（百万行数据集里这一条能省掉上百万次分配）。

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::detect::{Found, Kind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    /// 等长部分掩码（默认）
    Partial,
    /// HMAC-SHA256 伪名化，输出等长十六进制串
    Hmac,
}

/// 脱敏器。
pub struct Masker {
    strategy: Strategy,
    key: Vec<u8>,
}

impl std::fmt::Debug for Masker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 密钥不进日志
        f.debug_struct("Masker")
            .field("strategy", &self.strategy)
            .field("key_len", &self.key.len())
            .finish()
    }
}

impl Masker {
    pub fn partial() -> Self {
        Self {
            strategy: Strategy::Partial,
            key: Vec::new(),
        }
    }

    pub fn hmac(key: Vec<u8>) -> Self {
        Self {
            strategy: Strategy::Hmac,
            key,
        }
    }

    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// 单个值的脱敏结果（用于报告中的 `masked` 字段，调用次数受报告上限约束）。
    pub fn mask_value(&self, kind: Kind, raw: &str) -> String {
        let mut buf = Vec::with_capacity(raw.len() + 8);
        self.write_masked(kind, raw, &mut buf);
        String::from_utf8(buf).expect("掩码输出为合法 UTF-8")
    }

    /// 把整行按命中区间改写进 `out`（调用方保证 `founds` 按 start 升序且不重叠）。
    ///
    /// 复用外部传入的 `out` 缓冲（`clear()` 后重新填），避免每行都分配一个新 `Vec`；
    /// 对应 Java 里复用 `StringBuilder` 的做法。
    pub fn apply(&self, text: &str, founds: &[Found], out: &mut Vec<u8>) {
        out.clear();
        let bytes = text.as_bytes();
        let mut pos = 0usize;
        for f in founds {
            debug_assert!(f.start >= pos, "命中区间必须升序且不重叠");
            debug_assert!(f.end <= bytes.len(), "命中区间越界");
            out.extend_from_slice(&bytes[pos..f.start]);
            self.write_masked(f.kind, &text[f.start..f.end], out);
            pos = f.end;
        }
        out.extend_from_slice(&bytes[pos..]);
    }

    /// 把单个命中值的掩码**直接写进** `out`（零中间分配）。
    fn write_masked(&self, kind: Kind, raw: &str, out: &mut Vec<u8>) {
        match self.strategy {
            Strategy::Partial => write_partial(kind, raw, out),
            Strategy::Hmac => {
                let token = self.hmac_token(raw);
                out.extend_from_slice(token.as_bytes());
            }
        }
    }

    fn hmac_token(&self, raw: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("HMAC 支持任意长度密钥");
        mac.update(raw.as_bytes());
        let digest = mac.finalize().into_bytes();
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        let want = raw.len();
        if want <= hex.len() {
            hex[..want].to_string()
        } else {
            hex.repeat(want / hex.len() + 1)[..want].to_string()
        }
    }
}

fn write_partial(kind: Kind, raw: &str, out: &mut Vec<u8>) {
    if !raw.is_ascii() {
        // 兜底：自定义正则若匹配到多字节字符，按字符数整体掩码，保证不泄露
        out.extend(std::iter::repeat_n(b'*', raw.chars().count()));
        return;
    }
    match kind {
        // 11010519491231002X → 110105********002X
        Kind::IdCard => write_keep_edges(raw, 6, 4, out),
        // 6222020200112233446 → 622202*********3446
        Kind::BankCard => write_keep_edges(raw, 6, 4, out),
        // 13812345678 → 138****5678
        Kind::Phone => write_keep_edges(raw, 3, 4, out),
        // alice@corp.com → a****@corp.com
        Kind::Email => match raw.split_once('@') {
            Some((local, domain)) => {
                out.push(local.as_bytes()[0]);
                out.extend(std::iter::repeat_n(b'*', local.len().saturating_sub(1)));
                out.push(b'@');
                out.extend_from_slice(domain.as_bytes());
            }
            None => out.extend(std::iter::repeat_n(b'*', raw.len())),
        },
    }
}

/// 保留前后各 N 个字符，中间替换为 `*`（长度不变），直接写进 `out`。
fn write_keep_edges(raw: &str, front: usize, back: usize, out: &mut Vec<u8>) {
    let b = raw.as_bytes();
    let n = b.len();
    if n <= front + back {
        out.extend(std::iter::repeat_n(b'*', n));
        return;
    }
    out.extend_from_slice(&b[..front]);
    out.extend(std::iter::repeat_n(b'*', n - front - back));
    out.extend_from_slice(&b[n - back..]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::DetectorSet;

    fn m() -> Masker {
        Masker::partial()
    }

    #[test]
    fn id_card_masked() {
        assert_eq!(
            m().mask_value(Kind::IdCard, "11010519491231002X"),
            "110105********002X"
        );
        assert_eq!(
            m().mask_value(Kind::IdCard, "110101900101123"),
            "110101*****1123"
        );
    }

    #[test]
    fn phone_masked() {
        assert_eq!(m().mask_value(Kind::Phone, "13812345678"), "138****5678");
    }

    #[test]
    fn bank_masked() {
        assert_eq!(
            m().mask_value(Kind::BankCard, "4111111111111111"),
            "411111******1111"
        );
    }

    #[test]
    fn email_masked() {
        assert_eq!(
            m().mask_value(Kind::Email, "alice@corp.com"),
            "a****@corp.com"
        );
        assert_eq!(m().mask_value(Kind::Email, "a@corp.com"), "a@corp.com");
    }

    #[test]
    fn lengths_preserved() {
        let cases = [
            (Kind::IdCard, "11010519491231002X"),
            (Kind::BankCard, "4111111111111111"),
            (Kind::Phone, "13812345678"),
            (Kind::Email, "alice.wang@corp.com.cn"),
        ];
        for (k, v) in cases {
            assert_eq!(
                m().mask_value(k, v).len(),
                v.len(),
                "{k:?} 脱敏长度必须不变"
            );
        }
    }

    #[test]
    fn hmac_is_stable_and_irreversible() {
        let a = Masker::hmac(b"k1".to_vec());
        let b = Masker::hmac(b"k2".to_vec());
        let x = a.mask_value(Kind::Phone, "13812345678");
        let y = a.mask_value(Kind::Phone, "13812345678");
        let z = b.mask_value(Kind::Phone, "13812345678");
        assert_eq!(x, y, "同密钥同值必须稳定");
        assert_ne!(x, z, "换密钥必须变化");
        assert_eq!(x.len(), 11);
        assert_ne!(x, "13812345678");
    }

    #[test]
    fn idempotent_after_masking() {
        let set = DetectorSet::builtin();
        let line = "身份证11010519491231002X 手机13812345678 卡4111111111111111 邮箱alice@corp.com";
        let founds = set.detect(line);
        assert_eq!(founds.len(), 4, "四类都应命中: {founds:?}");

        let mut buf = Vec::new();
        m().apply(line, &founds, &mut buf);
        let masked = String::from_utf8(buf).unwrap();
        assert_eq!(masked.len(), line.len());
        assert!(set.detect(&masked).is_empty(), "脱敏后不应再命中: {masked}");
    }

    #[test]
    fn apply_keeps_surrounding_text() {
        let set = DetectorSet::builtin();
        let line = "tel:13812345678。";
        let founds = set.detect(line);
        let mut buf = Vec::new();
        m().apply(line, &founds, &mut buf);
        assert_eq!(String::from_utf8(buf).unwrap(), "tel:138****5678。");
    }
}
