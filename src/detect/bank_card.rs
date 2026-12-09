//! 银行卡检测：13–19 位数字 + Luhn 校验，并排除全同/顺序数字。

use regex::Regex;

use super::id_card::birth_date_valid;
use super::{Confidence, Detector, Found, Kind, LineCtx, digit_boundary_ok};

const PATTERN: &str = r"[0-9]{13,19}";

#[derive(Debug)]
pub struct BankCardDetector {
    re: Regex,
}

impl BankCardDetector {
    pub fn new(pattern: Option<&str>) -> Self {
        let re = match pattern {
            Some(p) => Regex::new(p).unwrap_or_else(|err| {
                tracing::warn!(pattern = p, %err, "银行卡自定义正则无效，回退内置规则");
                builtin()
            }),
            None => builtin(),
        };
        Self { re }
    }
}

fn builtin() -> Regex {
    Regex::new(PATTERN).expect("内置银行卡正则必须可编译")
}

impl Detector for BankCardDetector {
    fn kind(&self) -> Kind {
        Kind::BankCard
    }

    fn prefilter(&self, ctx: &LineCtx<'_>) -> bool {
        // 只有存在 13–19 位连续数字的行才值得跑正则
        ctx.has_run_between(13, 19)
    }

    fn detect(&self, ctx: &LineCtx<'_>, out: &mut Vec<Found>) {
        let text = ctx.text;
        for m in self.re.find_iter(text) {
            let s = m.as_str();
            if !digit_boundary_ok(text, m.start(), m.end()) {
                continue;
            }
            if is_all_same(s) || is_sequential(s) {
                continue;
            }
            // 15 / 18 位且出生日期合法 → 更像身份证，交给 IdCard 规则处理。
            // 否则像 `110105 19491231 002X` 这种号偶尔也会过 Luhn，
            // 会被误报成银行卡（类型报错，虽然脱敏结果看起来一样）。
            if matches!(s.len(), 15 | 18) && looks_like_id_card(s) {
                continue;
            }
            if !luhn_valid(s) {
                continue;
            }
            out.push(Found {
                kind: Kind::BankCard,
                start: m.start(),
                end: m.end(),
                confidence: Confidence::High,
            });
        }
    }
}

/// Luhn（模 10）校验。
pub fn luhn_valid(digits: &str) -> bool {
    let b = digits.as_bytes();
    if b.is_empty() || b.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for &c in b.iter().rev() {
        if !c.is_ascii_digit() {
            return false;
        }
        let mut d = u32::from(c - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

fn is_all_same(s: &str) -> bool {
    let b = s.as_bytes();
    b.iter().all(|c| *c == b[0])
}

fn is_sequential(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 {
        return true;
    }
    // 用模 10 差分处理 9↔0 的回绕，例如 9876543210987 也算顺序号
    let asc = b
        .windows(2)
        .all(|w| (w[1] as i32 - w[0] as i32).rem_euclid(10) == 1);
    let desc = b
        .windows(2)
        .all(|w| (w[1] as i32 - w[0] as i32).rem_euclid(10) == 9);
    asc || desc
}

fn looks_like_id_card(s: &str) -> bool {
    if s.len() == 18 {
        birth_date_valid(&s[6..14])
    } else {
        // 15 位：yyMMdd 位于 6..12
        let birth = format!("19{}", &s[6..12]);
        birth_date_valid(&birth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(text: &str) -> Vec<Found> {
        let ctx = LineCtx::new(text);
        let mut out = Vec::new();
        BankCardDetector::new(None).detect(&ctx, &mut out);
        out
    }

    #[test]
    fn luhn_basics() {
        assert!(luhn_valid("4111111111111111"), "Visa 测试卡应通过");
        assert!(!luhn_valid("4111111111111112"));
        assert!(!luhn_valid("1234"));
        assert!(!luhn_valid("4111-1111"));
    }

    #[test]
    fn detects_valid_card() {
        let h = hits("card: 4111111111111111");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].confidence, Confidence::High);
    }

    #[test]
    fn detects_19_digit_card() {
        // 用 Luhn 反推校验位，保证样本自身合法
        let mut num = String::new();
        for d in 0..=9u8 {
            let cand = format!("622202020011223344{d}");
            if luhn_valid(&cand) {
                num = cand;
                break;
            }
        }
        assert!(!num.is_empty(), "应能构造出合法的 19 位卡号");
        assert_eq!(hits(&num).len(), 1);
    }

    #[test]
    fn rejects_all_same_and_sequential() {
        assert!(hits("0000000000000000").is_empty());
        assert!(hits("1234567890123").is_empty());
        assert!(hits("9876543210987").is_empty());
    }

    #[test]
    fn rejects_bad_luhn() {
        assert!(hits("4111111111111112").is_empty());
    }

    #[test]
    fn does_not_steal_18_digit_id() {
        // 18 位身份证形态（出生日期合法）不按银行卡报
        assert!(hits("11010519491231002X").is_empty());
    }
}
