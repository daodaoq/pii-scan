//! 命令行定义：用 clap 的 `derive` 把结构体直接变成参数解析器。
//!
//! 对照 Java 世界的 picocli/commons-cli：这里不用手写 `getOptionValue("suffix")`，
//! 字段名 + 属性宏就是命令行契约，`--help` 文案直接来自 doc 注释。
//! 参数校验（比如 `50MB` 这种尺寸写法）通过 `value_parser` 在解析阶段完成，
//! 非法参数以退出码 2 结束，不会走到业务逻辑里。

use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};

use crate::detect::Confidence;

#[derive(Debug, Parser)]
#[command(
    name = "pii-scan",
    version,
    about = "流式敏感数据扫描器：识别身份证 / 手机号 / 银行卡 / 邮箱并生成同目录脱敏副本",
    long_about = None
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 扫描一个文件（或目录），在源文件同级目录生成脱敏副本
    Scan(ScanArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MaskStrategyArg {
    /// 等长部分掩码（默认）
    Partial,
    /// HMAC-SHA256 伪名化（等长十六进制，不可逆且同值稳定）
    Hmac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Json,
    Md,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConfidenceArg {
    High,
    Medium,
    Low,
}

impl From<ConfidenceArg> for Confidence {
    fn from(v: ConfidenceArg) -> Self {
        match v {
            ConfidenceArg::High => Confidence::High,
            ConfidenceArg::Medium => Confidence::Medium,
            ConfidenceArg::Low => Confidence::Low,
        }
    }
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// 待识别的文件路径（也支持传目录，走目录模式）
    pub path: PathBuf,

    /// 输出文件后缀，默认 .masked → a.csv / a.masked.csv
    #[arg(long, default_value = ".masked", value_name = "SUFFIX")]
    pub suffix: String,

    /// 输出文件已存在时允许覆盖（默认拒绝）
    #[arg(long)]
    pub force: bool,

    /// 只识别、不生成脱敏文件（配合 --report 做纯检测）
    #[arg(long)]
    pub no_mask: bool,

    /// 脱敏策略
    #[arg(long, value_enum, default_value_t = MaskStrategyArg::Partial, value_name = "partial|hmac")]
    pub mask_strategy: MaskStrategyArg,

    /// HMAC 密钥文件（不写在命令行，避免进 shell 历史）
    #[arg(long, value_name = "FILE")]
    pub hmac_key_file: Option<PathBuf>,

    /// 额外输出识别报告
    #[arg(long, value_name = "FILE")]
    pub report: Option<PathBuf>,

    /// 报告格式
    #[arg(long, value_enum, default_value_t = ReportFormat::Json, value_name = "json|md")]
    pub format: ReportFormat,

    /// 目录模式下只扫描匹配的文件，可重复
    #[arg(long, value_name = "GLOB")]
    pub include: Vec<String>,

    /// 排除文件/目录，可重复（默认已排除 target/.git/node_modules 等）
    #[arg(long, value_name = "GLOB")]
    pub exclude: Vec<String>,

    /// 单文件上限，默认 50MB（支持 10MB / 1GB 写法）
    #[arg(long, default_value = "50MB", value_name = "SIZE", value_parser = parse_size)]
    pub max_file_size: u64,

    /// 目录模式的并行线程数，默认 = CPU 核数
    #[arg(long, value_name = "N")]
    pub threads: Option<usize>,

    /// 只处理不低于该置信度的命中
    #[arg(long, value_enum, default_value_t = ConfidenceArg::Medium, value_name = "high|medium|low")]
    pub min_confidence: ConfidenceArg,

    /// 自定义规则 YAML（覆盖内置规则的关键词/正则/开关）
    #[arg(long, value_name = "FILE")]
    pub rules: Option<PathBuf>,

    /// 跟随符号链接（默认不跟随，避免软链循环与越界读取）
    #[arg(long)]
    pub follow_links: bool,

    /// 详细输出：列出每个文件的命中数
    #[arg(short, long, action = ArgAction::Count)]
    pub verbose: u8,

    /// 只输出摘要
    #[arg(short, long, conflicts_with = "verbose")]
    pub quiet: bool,

    /// 有命中时退出码为 1（给 CI 用）
    #[arg(long)]
    pub fail_on_findings: bool,

    /// 只统计，不写任何文件
    #[arg(long)]
    pub dry_run: bool,
}

/// 解析 `50MB` / `1GB` / `1024` 这类尺寸写法（1024 进制）。
fn parse_size(raw: &str) -> std::result::Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("尺寸不能为空".into());
    }
    let (num, unit) = match s.find(|c: char| !(c.is_ascii_digit() || c == '.')) {
        Some(idx) => (&s[..idx], s[idx..].trim()),
        None => (s, ""),
    };
    let value: f64 = num
        .parse()
        .map_err(|_| format!("无法解析尺寸数字：{raw}"))?;
    let mult: f64 = match unit.to_ascii_uppercase().as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => return Err(format!("未知尺寸单位：{other}")),
    };
    let bytes = value * mult;
    if !bytes.is_finite() || bytes < 0.0 {
        return Err(format!("尺寸非法：{raw}"));
    }
    Ok(bytes as u64)
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("50MB").unwrap(), 50 * 1024 * 1024);
        assert_eq!(parse_size("1GB").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_size("1.5 mb").unwrap(), 1572864);
        assert!(parse_size("xx").is_err());
        assert!(parse_size("10XB").is_err());
    }
}
