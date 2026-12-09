use std::path::PathBuf;

use thiserror::Error;

/// 库层错误：调用方可以 `match` 具体类型；应用层统一转成 `anyhow`。
#[derive(Debug, Error)]
pub enum ScanError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("输出文件已存在：{0}（确认要覆盖请加 --force）")]
    OutputExists(PathBuf),

    #[error("报告文件已存在：{0}（确认要覆盖请加 --force）")]
    ReportExists(PathBuf),

    #[error("无法确定输出目录：{0}")]
    NoParent(PathBuf),

    #[error("规则文件解析失败：{0}")]
    RuleParse(String),

    #[error("规则「{rule}」无效：{reason}")]
    RuleInvalid { rule: String, reason: String },

    #[error("HMAC 密钥文件为空或不可读：{0}")]
    HmacKey(PathBuf),

    #[error("路径不存在：{0}")]
    NotFound(PathBuf),
}

impl ScanError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, ScanError>;
