//! 邮箱检测：常规邮箱正则 + 域名合法性检查。

use regex::Regex;

use super::{Confidence, Detector, Found, Kind, LineCtx, email_boundary_ok};

const PATTERN: &str = r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}";

#[derive(Debug)]
pub struct EmailDetector {
    re: Regex,
}

impl EmailDetector {
    pub fn new(pattern: Option<&str>) -> Self {
        let re = match pattern {
            Some(p) => Regex::new(p).unwrap_or_else(|err| {
                tracing::warn!(pattern = p, %err, "邮箱自定义正则无效，回退内置规则");
                builtin()
            }),
            None => builtin(),
        };
        Self { re }
    }
}

fn builtin() -> Regex {
    Regex::new(PATTERN).expect("内置邮箱正则必须可编译")
}

impl Detector for EmailDetector {
    fn kind(&self) -> Kind {
        Kind::Email
    }

    fn prefilter(&self, ctx: &LineCtx<'_>) -> bool {
        ctx.has_at
    }

    fn detect(&self, ctx: &LineCtx<'_>, out: &mut Vec<Found>) {
        let text = ctx.text;
        for m in self.re.find_iter(text) {
            let s = m.as_str();
            if !email_boundary_ok(text, m.start(), m.end()) {
                continue;
            }
            let Some((local, domain)) = s.split_once('@') else {
                continue;
            };
            if !valid_local(local) || !valid_domain(domain) {
                continue;
            }
            out.push(Found {
                kind: Kind::Email,
                start: m.start(),
                end: m.end(),
                confidence: Confidence::High,
            });
        }
    }
}

fn valid_local(local: &str) -> bool {
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return false;
    }
    local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
}

fn valid_domain(domain: &str) -> bool {
    if domain.len() < 4 || domain.len() > 255 {
        return false;
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    if domain.starts_with('-') {
        return false;
    }
    // 每段非空且不以 '-' 开头/结尾
    domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(text: &str) -> Vec<Found> {
        let ctx = LineCtx::new(text);
        let mut out = Vec::new();
        EmailDetector::new(None).detect(&ctx, &mut out);
        out
    }

    #[test]
    fn basic() {
        let h = hits("联系 alice.wang+test@corp.com.cn 谢谢");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].confidence, Confidence::High);
        assert_eq!(h[0].len(), "alice.wang+test@corp.com.cn".len());
    }

    #[test]
    fn rejects_incomplete() {
        assert!(hits("mailto: a@b").is_empty());
        assert!(hits("a@b.c").is_empty(), "TLD 少于 2 位应拒绝");
        assert!(hits("@corp.com").is_empty());
        assert!(hits("a..b@corp.com").is_empty());
        assert!(hits("a@-corp.com").is_empty());
    }

    #[test]
    fn multiple_in_line() {
        assert_eq!(hits("a@x.com, b@y.org").len(), 2);
    }
}
