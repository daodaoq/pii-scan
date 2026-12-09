//! 检测器注册表与公共类型。
//!
//! 扩展点：新增一种规则 = 新建一个实现 [`Detector`] 的结构体 + 在
//! [`DetectorSet::builtin`] 里注册一行，主流程（扫描/脱敏/报告）无需改动。
//!
//! 设计上刻意分成三步，和「一把梭跑一堆正则」的写法相比更慢启动、更快收敛：
//! 1. `LineCtx` 一次性算出行内数字个数/是否含 `@`（约等于 Java 里先扫一遍 `line.indexOf`）；
//! 2. 每个检测器先看 `prefilter`，绝大多数行在这里就被否掉，正则根本不跑；
//! 3. 只有候选行才跑正则 + 数学校验（校验位 / Luhn / 出生日期）。

pub mod bank_card;
pub mod email;
pub mod id_card;
pub mod phone;

use std::collections::BTreeMap;

use serde::Serialize;

/// 敏感数据类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    IdCard,
    BankCard,
    Phone,
    Email,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::IdCard, Kind::BankCard, Kind::Phone, Kind::Email];

    pub fn index(self) -> usize {
        match self {
            Kind::IdCard => 0,
            Kind::BankCard => 1,
            Kind::Phone => 2,
            Kind::Email => 3,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::IdCard => "idCard",
            Kind::BankCard => "bankCard",
            Kind::Phone => "phone",
            Kind::Email => "email",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Kind::IdCard => "身份证",
            Kind::BankCard => "银行卡",
            Kind::Phone => "手机号",
            Kind::Email => "邮箱",
        }
    }
}

/// 置信度。枚举顺序即大小顺序：`Low < Medium < High`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "Low",
            Confidence::Medium => "Medium",
            Confidence::High => "High",
        }
    }

    pub fn meets(self, min: Confidence) -> bool {
        self >= min
    }
}

/// 一处命中。`start/end` 是**字节偏移**，且保证落在 ASCII 区间上（不会切坏 UTF-8）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    pub confidence: Confidence,
}

impl Found {
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// 数字串长度直方图的最大桶（超过 20 位的串都算进第 20 桶）
pub const MAX_RUN_BUCKET: usize = 20;

/// 单行预先算好的一次性特征，所有检测器共享，避免重复扫描整行。
///
/// `runs[len]` = 这一行里「连续数字、长度为 len」的段数。有了它，
/// 银行卡/身份证/手机号三个正则就只在「真的存在对应长度数字串」的行上才启动：
/// 日志里 `rid=000000000001`（12 位）这种行会被一次性挡掉，不用跑任何正则。
///
/// 代价是每行多一次字节扫描（纯比较，约 1–2 GB/s），换来的是省掉 3 次 DFA 扫描。
#[derive(Debug, Clone, Copy)]
pub struct LineCtx<'a> {
    pub text: &'a str,
    /// 行内 ASCII 数字总个数
    pub digits: usize,
    /// 行内是否含 `@`
    pub has_at: bool,
    /// 连续数字串长度直方图：`runs[n]` = 长度为 n 的数字串个数（n 上限 20）
    runs: [u8; MAX_RUN_BUCKET + 1],
}

impl<'a> LineCtx<'a> {
    pub fn new(text: &'a str) -> Self {
        let bytes = text.as_bytes();
        let mut runs = [0u8; MAX_RUN_BUCKET + 1];
        let mut digits = 0usize;
        let mut cur = 0usize;

        for &b in bytes {
            if b.is_ascii_digit() {
                digits += 1;
                cur += 1;
            } else if cur > 0 {
                let bucket = cur.min(MAX_RUN_BUCKET);
                runs[bucket] = runs[bucket].saturating_add(1);
                cur = 0;
            }
        }
        if cur > 0 {
            let bucket = cur.min(MAX_RUN_BUCKET);
            runs[bucket] = runs[bucket].saturating_add(1);
        }

        let has_at = memchr::memchr(b'@', bytes).is_some();
        Self {
            text,
            digits,
            has_at,
            runs,
        }
    }

    /// 是否存在「长度恰好为 len」的连续数字串。
    pub fn has_run(&self, len: usize) -> bool {
        len <= MAX_RUN_BUCKET && self.runs[len] > 0
    }

    /// 是否存在长度落在 `[lo, hi]` 内的连续数字串。
    pub fn has_run_between(&self, lo: usize, hi: usize) -> bool {
        self.runs[lo.min(MAX_RUN_BUCKET)..=hi.min(MAX_RUN_BUCKET)]
            .iter()
            .any(|n| *n > 0)
    }
}

/// 一个检测器。
pub trait Detector: Send + Sync {
    fn kind(&self) -> Kind;

    /// 极廉价的预过滤：绝大多数行在这里就被排除，避免跑正则。
    fn prefilter(&self, ctx: &LineCtx<'_>) -> bool;

    /// 精确匹配 + 校验（校验位 / 出生日期 / Luhn / 上下文）。
    ///
    /// 结果 push 到 `out` 而不是返回新 `Vec`：单行可能被 4 个检测器处理，
    /// 百万行就是几百万次小分配，改成复用缓冲后这部分开销直接归零。
    fn detect(&self, ctx: &LineCtx<'_>, out: &mut Vec<Found>);
}

/// 规则覆盖项（来自 `--rules` YAML）。
#[derive(Debug, Clone)]
pub struct RuleOverride {
    pub enabled: bool,
    pub pattern: Option<String>,
    pub keywords: Option<Vec<String>>,
    pub confidence: Option<Confidence>,
}

/// 覆盖表：只包含用户显式配置过的类型。
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub overrides: BTreeMap<Kind, RuleOverride>,
}

impl RuleSet {
    pub fn get(&self, kind: Kind) -> Option<&RuleOverride> {
        self.overrides.get(&kind)
    }
}

/// 检测器集合。
pub struct DetectorSet {
    detectors: Vec<Box<dyn Detector>>,
    enabled: [bool; 4],
}

impl std::fmt::Debug for DetectorSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetectorSet")
            .field("count", &self.detectors.len())
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl DetectorSet {
    /// 全部内置规则（开箱可用）。
    pub fn builtin() -> Self {
        Self::from_rules(&RuleSet::default())
    }

    /// 内置规则 + 用户覆盖。
    pub fn from_rules(rules: &RuleSet) -> Self {
        let mut detectors: Vec<Box<dyn Detector>> = Vec::new();
        let mut enabled = [true; 4];

        let mut push = |kind: Kind, det: Box<dyn Detector>, rule: Option<&RuleOverride>| {
            let is_on = rule.map(|r| r.enabled).unwrap_or(true);
            enabled[kind.index()] = is_on;
            if is_on {
                detectors.push(det);
            }
        };

        let r = rules.get(Kind::IdCard);
        push(
            Kind::IdCard,
            Box::new(id_card::IdCardDetector::new(
                r.and_then(|x| x.pattern.as_deref()),
            )),
            r,
        );

        let r = rules.get(Kind::BankCard);
        push(
            Kind::BankCard,
            Box::new(bank_card::BankCardDetector::new(
                r.and_then(|x| x.pattern.as_deref()),
            )),
            r,
        );

        let r = rules.get(Kind::Phone);
        push(
            Kind::Phone,
            Box::new(phone::PhoneDetector::new(
                r.and_then(|x| x.pattern.as_deref()),
                r.and_then(|x| x.keywords.as_deref()),
                r.and_then(|x| x.confidence),
            )),
            r,
        );

        let r = rules.get(Kind::Email);
        push(
            Kind::Email,
            Box::new(email::EmailDetector::new(
                r.and_then(|x| x.pattern.as_deref()),
            )),
            r,
        );

        Self { detectors, enabled }
    }

    pub fn is_enabled(&self, kind: Kind) -> bool {
        self.enabled[kind.index()]
    }

    /// 单行检测：返回按 start 升序、互不重叠的命中。
    pub fn detect(&self, text: &str) -> Vec<Found> {
        let mut out = Vec::new();
        self.detect_into(text, &mut out);
        out
    }

    /// 单行检测（复用调用方缓冲，热路径用这个，避免每行分配）。
    pub fn detect_into(&self, text: &str, out: &mut Vec<Found>) {
        out.clear();
        if self.detectors.is_empty() {
            return;
        }
        let ctx = LineCtx::new(text);
        for d in &self.detectors {
            if d.prefilter(&ctx) {
                d.detect(&ctx, out);
            }
        }
        resolve_in_place(out);
    }
}

/// 冲突消解：置信度优先 → 长匹配优先 → 靠前者优先；保证结果不重叠。
///
/// 为什么需要：同一个 18 位数字可能同时被「身份证」和「银行卡」的候选抓住，
/// 脱敏时如果两段区间重叠就会写坏输出（长度按两次扣），所以必须先裁决。
///
/// 原地完成（排序 + 双指针覆盖写），不额外分配：命中数通常 < 10。
fn resolve_in_place(founds: &mut Vec<Found>) {
    founds.retain(|f| !f.is_empty());
    founds.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.len().cmp(&a.len()))
            .then_with(|| a.start.cmp(&b.start))
    });

    let mut kept = 0usize;
    for read in 0..founds.len() {
        let f = founds[read];
        let overlaps = founds[..kept]
            .iter()
            .any(|p| f.start < p.end && p.start < f.end);
        if !overlaps {
            founds[kept] = f;
            kept += 1;
        }
    }
    founds.truncate(kept);
    founds.sort_by_key(|f| f.start);
}

/// 匹配两侧不能是数字。
///
/// `regex` crate 不支持 `(?<!\d)` / `(?!\d)` 这类环视（它只保证线性时间、无回溯，
/// 所以干脆不提供环视），这里改成「正则只负责找候选，边界由函数检查」，
/// 效果与环视等价，且没有回溯风险。
pub fn digit_boundary_ok(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let prev_ok = start == 0 || !b[start - 1].is_ascii_digit();
    let next_ok = end >= b.len() || !b[end].is_ascii_digit();
    prev_ok && next_ok
}

/// 邮箱边界：两侧不能是邮箱合法字符，避免从长串中间截取。
pub fn email_boundary_ok(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let ok_prev = start == 0 || !is_email_byte(b[start - 1]);
    let ok_next = end >= b.len() || !is_email_byte(b[end]);
    ok_prev && ok_next
}

fn is_email_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-' | b'@')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_prefers_high_confidence() {
        let mut founds = vec![
            Found {
                kind: Kind::Phone,
                start: 0,
                end: 11,
                confidence: Confidence::Medium,
            },
            Found {
                kind: Kind::BankCard,
                start: 0,
                end: 16,
                confidence: Confidence::High,
            },
        ];
        resolve_in_place(&mut founds);
        assert_eq!(founds.len(), 1);
        assert_eq!(founds[0].kind, Kind::BankCard);
    }

    #[test]
    fn line_ctx_counts() {
        let c = LineCtx::new("tel 13812345678 a@b.com");
        assert_eq!(c.digits, 11);
        assert!(c.has_at);
    }
}
