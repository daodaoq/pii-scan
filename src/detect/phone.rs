//! 手机号检测：`1[3-9]\d{9}` + 数字边界 + 上下文关键词加权。

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;

use super::{Confidence, Detector, Found, Kind, LineCtx, digit_boundary_ok};

const PATTERN: &str = r"1[3-9][0-9]{9}";
const DEFAULT_KEYWORDS: &[&str] = &[
    "手机",
    "电话",
    "联系方式",
    "联系电话",
    "手机号",
    "tel",
    "phone",
    "mobile",
    "cell",
];

#[derive(Debug)]
pub struct PhoneDetector {
    re: Regex,
    keywords: AhoCorasick,
    /// 无上下文时的置信度（默认 Medium：宁可多报，不默认漏报）
    base_confidence: Confidence,
}

impl PhoneDetector {
    pub fn new(
        pattern: Option<&str>,
        keywords: Option<&[String]>,
        base_confidence: Option<Confidence>,
    ) -> Self {
        let re = match pattern {
            Some(p) => Regex::new(p).unwrap_or_else(|err| {
                tracing::warn!(pattern = p, %err, "手机号自定义正则无效，回退内置规则");
                builtin()
            }),
            None => builtin(),
        };

        let own: Vec<String> = keywords
            .map(|k| k.to_vec())
            .unwrap_or_else(|| DEFAULT_KEYWORDS.iter().map(|s| s.to_string()).collect());
        let patterns: Vec<&str> = own.iter().map(String::as_str).collect();
        let keywords = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .unwrap_or_else(|err| {
                tracing::warn!(%err, "关键词自动机构建失败，上下文加权关闭");
                AhoCorasick::new(["手机"]).expect("单关键词构建必须成功")
            });

        Self {
            re,
            keywords,
            base_confidence: base_confidence.unwrap_or(Confidence::Medium),
        }
    }
}

fn builtin() -> Regex {
    Regex::new(PATTERN).expect("内置手机号正则必须可编译")
}

impl Detector for PhoneDetector {
    fn kind(&self) -> Kind {
        Kind::Phone
    }

    fn prefilter(&self, ctx: &LineCtx<'_>) -> bool {
        // 手机号是「恰好 11 位」的数字串：12 位以上说明是别的编号，直接不跑正则
        ctx.has_run(11)
    }

    fn detect(&self, ctx: &LineCtx<'_>, out: &mut Vec<Found>) {
        let text = ctx.text;
        let has_context = self.keywords.is_match(text);
        for m in self.re.find_iter(text) {
            if !digit_boundary_ok(text, m.start(), m.end()) {
                continue;
            }
            let confidence = if has_context {
                Confidence::High
            } else {
                self.base_confidence
            };
            out.push(Found {
                kind: Kind::Phone,
                start: m.start(),
                end: m.end(),
                confidence,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det() -> PhoneDetector {
        PhoneDetector::new(None, None, None)
    }

    fn hits(text: &str) -> Vec<Found> {
        let ctx = LineCtx::new(text);
        let mut out = Vec::new();
        det().detect(&ctx, &mut out);
        out
    }

    #[test]
    fn plain_number_is_medium() {
        let h = hits("编号 13812345678 已登记");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].confidence, Confidence::Medium);
    }

    #[test]
    fn context_raises_confidence() {
        let h = hits("联系电话: 13812345678");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].confidence, Confidence::High);
    }

    #[test]
    fn rejects_longer_digit_run() {
        assert!(hits("138123456789").is_empty(), "12 位数字不应匹配");
        assert!(hits("113812345678").is_empty(), "前导 1 的 12 位不应匹配");
    }

    #[test]
    fn rejects_invalid_prefix() {
        assert!(hits("12812345678").is_empty());
        assert!(hits("10012345678").is_empty());
    }
}
