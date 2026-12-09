//! 规则配置：内置默认规则写死在代码里（开箱可用），`--rules` 可选覆盖。

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::detect::{Confidence, Kind, RuleOverride, RuleSet};
use crate::error::{Result, ScanError};

#[derive(Debug, Deserialize)]
struct RulesFile {
    #[serde(default)]
    #[allow(dead_code)]
    version: Option<u32>,
    #[serde(default)]
    rules: BTreeMap<String, RawRule>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawRule {
    enabled: Option<bool>,

    /// 覆盖该类型的匹配正则（校验器仍然生效）
    pattern: Option<String>,

    /// 覆盖上下文关键词（仅手机号使用）
    keywords: Option<Vec<String>>,

    /// 覆盖无上下文时的置信度
    confidence: Option<String>,
}

/// 从 YAML 文件加载覆盖规则；文件不存在或非法时返回错误。
pub fn load_rules(path: &Path) -> Result<RuleSet> {
    if !path.exists() {
        return Err(ScanError::NotFound(path.to_path_buf()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| ScanError::io(path, e))?;
    parse_rules(&text)
}

/// 解析 YAML 文本并做合法性校验（正则可编译、类型可识别）。
pub fn parse_rules(text: &str) -> Result<RuleSet> {
    let file: RulesFile =
        serde_yaml::from_str(text).map_err(|e| ScanError::RuleParse(e.to_string()))?;

    let mut overrides = BTreeMap::new();
    for (name, raw) in file.rules {
        let kind = kind_by_name(&name).ok_or_else(|| ScanError::RuleInvalid {
            rule: name.clone(),
            reason: "未知规则类型（可用：idCard / bankCard / phone / email）".into(),
        })?;

        if let Some(p) = &raw.pattern {
            if let Err(e) = regex::Regex::new(p) {
                return Err(ScanError::RuleInvalid {
                    rule: name.clone(),
                    reason: format!("正则不可编译：{e}"),
                });
            }
        }

        let confidence = match raw.confidence.as_deref() {
            None => None,
            Some(s) => Some(match s.to_ascii_lowercase().as_str() {
                "high" => Confidence::High,
                "medium" => Confidence::Medium,
                "low" => Confidence::Low,
                other => {
                    return Err(ScanError::RuleInvalid {
                        rule: name.clone(),
                        reason: format!("未知置信度：{other}"),
                    });
                }
            }),
        };

        if matches!(raw.keywords.as_ref(), Some(k) if k.is_empty()) {
            return Err(ScanError::RuleInvalid {
                rule: name.clone(),
                reason: "keywords 不能为空数组".into(),
            });
        }

        overrides.insert(
            kind,
            RuleOverride {
                enabled: raw.enabled.unwrap_or(true),
                pattern: raw.pattern,
                keywords: raw.keywords,
                confidence,
            },
        );
    }

    Ok(RuleSet { overrides })
}

fn kind_by_name(name: &str) -> Option<Kind> {
    match name {
        "idCard" | "id_card" | "idcard" => Some(Kind::IdCard),
        "bankCard" | "bank_card" | "bankcard" => Some(Kind::BankCard),
        "phone" | "mobile" => Some(Kind::Phone),
        "email" | "mail" => Some(Kind::Email),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_yaml_is_valid() {
        let text = include_str!("../rules/default.yaml");
        let set = parse_rules(text).expect("仓库自带的 default.yaml 必须可解析");
        assert_eq!(set.overrides.len(), 4);
    }

    #[test]
    fn disable_rule() {
        let set = parse_rules("rules:\n  phone:\n    enabled: false\n").unwrap();
        assert!(!set.get(Kind::Phone).unwrap().enabled);
        let detectors = crate::detect::DetectorSet::from_rules(&set);
        assert!(!detectors.is_enabled(Kind::Phone));
        assert!(detectors.detect("13812345678").is_empty());
    }

    #[test]
    fn bad_pattern_rejected() {
        let err = parse_rules("rules:\n  phone:\n    pattern: \"([\"\n").unwrap_err();
        assert!(matches!(err, ScanError::RuleInvalid { .. }), "应报规则无效");
    }

    #[test]
    fn unknown_rule_rejected() {
        assert!(parse_rules("rules:\n  ssn:\n    enabled: true\n").is_err());
    }
}
