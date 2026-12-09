//! 身份证检测：18 位（GB 11643 校验位 + 出生日期）与 15 位老号码。

use regex::Regex;

use super::{Confidence, Detector, Found, Kind, LineCtx, digit_boundary_ok};

const PATTERN_18: &str =
    r"[1-9][0-9]{5}(?:19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]";
const PATTERN_15: &str =
    r"[1-9][0-9]{5}[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}";

/// 加权因子（GB 11643-1999）
const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
/// 校验码映射：余数 0..10 → 1 0 X 9 8 7 6 5 4 3 2
const CHECK_CHARS: [u8; 11] = *b"10X98765432";

#[derive(Debug)]
pub struct IdCardDetector {
    r18: Regex,
    r15: Regex,
}

impl IdCardDetector {
    pub fn new(pattern: Option<&str>) -> Self {
        let r18 = match pattern {
            Some(p) => Regex::new(p).unwrap_or_else(|err| {
                tracing::warn!(pattern = p, %err, "身份证自定义正则无效，回退内置规则");
                builtin18()
            }),
            None => builtin18(),
        };
        Self {
            r18,
            r15: Regex::new(PATTERN_15).expect("内置 15 位身份证正则必须可编译"),
        }
    }
}

fn builtin18() -> Regex {
    Regex::new(PATTERN_18).expect("内置 18 位身份证正则必须可编译")
}

impl Detector for IdCardDetector {
    fn kind(&self) -> Kind {
        Kind::IdCard
    }

    fn prefilter(&self, ctx: &LineCtx<'_>) -> bool {
        // 18 位正文 = 17 位数字 + 校验位（数字或 X），所以要看 17/18 位；
        // 15 位老号则是 15 位纯数字。
        ctx.has_run(15) || ctx.has_run(17) || ctx.has_run(18)
    }

    fn detect(&self, ctx: &LineCtx<'_>, out: &mut Vec<Found>) {
        let text = ctx.text;

        for m in self.r18.find_iter(text) {
            let s = m.as_str();
            if !digit_boundary_ok(text, m.start(), m.end()) {
                continue;
            }
            if !birth_date_valid(&s[6..14]) {
                continue;
            }
            let confidence = if checksum18_valid(s) {
                Confidence::High
            } else {
                Confidence::Medium
            };
            out.push(Found {
                kind: Kind::IdCard,
                start: m.start(),
                end: m.end(),
                confidence,
            });
        }

        for m in self.r15.find_iter(text) {
            if !digit_boundary_ok(text, m.start(), m.end()) {
                continue;
            }
            // 15 位老号码：出生年为 19xx，整体补 19 后校验日期
            let s = m.as_str();
            let birth = format!("19{}", &s[6..12]);
            if !birth_date_valid(&birth) {
                continue;
            }
            out.push(Found {
                kind: Kind::IdCard,
                start: m.start(),
                end: m.end(),
                confidence: Confidence::Medium,
            });
        }
    }
}

/// GB 11643 校验位。
pub fn checksum18_valid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 18 {
        return false;
    }
    let mut sum = 0u32;
    for (i, w) in WEIGHTS.iter().enumerate() {
        let d = b[i].wrapping_sub(b'0');
        if d > 9 {
            return false;
        }
        sum += u32::from(d) * w;
    }
    let expect = CHECK_CHARS[(sum % 11) as usize];
    b[17].to_ascii_uppercase() == expect
}

/// `yyyymmdd` 是否合法（含闰年规则）。
pub fn birth_date_valid(yyyymmdd: &str) -> bool {
    let b = yyyymmdd.as_bytes();
    if b.len() != 8 || !b.iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let year: i32 = yyyymmdd[0..4].parse().unwrap_or(0);
    let month: u32 = yyyymmdd[4..6].parse().unwrap_or(0);
    let day: u32 = yyyymmdd[6..8].parse().unwrap_or(0);
    crate::timeutil::valid_date(year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det() -> IdCardDetector {
        IdCardDetector::new(None)
    }

    fn hits(text: &str) -> Vec<Found> {
        let ctx = LineCtx::new(text);
        let mut out = Vec::new();
        det().detect(&ctx, &mut out);
        out
    }

    #[test]
    fn valid_18() {
        // GB 11643 标准示例号，校验位为 X
        let s = "11010519491231002X";
        assert!(checksum18_valid(s), "校验位应通过");
        let line = format!("身份证: {s}");
        let h = hits(&line);
        assert_eq!(h.len(), 1);
        assert_eq!(&line[h[0].start..h[0].end], s);
        assert_eq!(h[0].confidence, Confidence::High);
    }

    #[test]
    fn lower_x_accepted() {
        assert!(checksum18_valid("11010519491231002x"));
        assert_eq!(hits("11010519491231002x").len(), 1);
    }

    #[test]
    fn bad_checksum_is_medium() {
        // 末位改成 1，校验位不通过，但格式/日期合法 → Medium
        let h = hits("110105194912310021");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].confidence, Confidence::Medium);
    }

    #[test]
    fn invalid_birth_date_rejected() {
        assert!(hits("110101199002301234").is_empty(), "2 月 30 日应拒绝");
        assert!(hits("110101199013011234").is_empty(), "13 月应拒绝");
    }

    #[test]
    fn legacy_15() {
        let h = hits("110101900101123");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].confidence, Confidence::Medium);
        assert_eq!(h[0].len(), 15);
    }

    #[test]
    fn long_digit_run_not_truncated() {
        // 19 位连续数字不应被当作身份证截取
        assert!(hits("1101011990010112345").is_empty());
    }

    #[test]
    fn short_number_not_matched() {
        assert!(hits("1234567890123").is_empty());
    }
}
