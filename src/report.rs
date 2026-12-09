//! 报告聚合与写出（JSON / Markdown）。
//!
//! 铁律：报告里**永远不放明文**，只放脱敏片段。

use std::io::Write;
use std::path::Path;

use serde::Serialize;

use crate::atomic::AtomicFile;
use crate::cli::ReportFormat;
use crate::detect::{Confidence, Kind};
use crate::error::{Result, ScanError};

pub const TOOL_NAME: &str = "pii-scan";

/// 四类命中的计数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts(pub [usize; 4]);

impl Counts {
    pub fn add(&mut self, kind: Kind) {
        self.0[kind.index()] += 1;
    }

    pub fn get(&self, kind: Kind) -> usize {
        self.0[kind.index()]
    }

    pub fn total(&self) -> usize {
        self.0.iter().sum()
    }

    pub fn merge(&mut self, other: &Counts) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a += *b;
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub tool: Tool,
    pub scan: ScanMeta,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub skipped: Vec<Skipped>,
}

#[derive(Debug, Serialize)]
pub struct Tool {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanMeta {
    pub root: String,
    pub started_at: String,
    pub duration_ms: u64,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub id_card: usize,
    pub phone: usize,
    pub bank_card: usize,
    pub email: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub kind: Kind,
    pub confidence: Confidence,
    pub masked: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Skipped {
    pub file: String,
    pub reason: &'static str,
}

impl Report {
    pub fn new(root: String, started_at: String, duration_ms: u64) -> Self {
        Self {
            tool: Tool {
                name: TOOL_NAME,
                version: env!("CARGO_PKG_VERSION"),
            },
            scan: ScanMeta {
                root,
                started_at,
                duration_ms,
                files_scanned: 0,
                files_skipped: 0,
                bytes_scanned: 0,
            },
            summary: Summary {
                id_card: 0,
                phone: 0,
                bank_card: 0,
                email: 0,
                truncated: false,
            },
            findings: Vec::new(),
            skipped: Vec::new(),
        }
    }

    pub fn set_counts(&mut self, counts: &Counts) {
        self.summary.id_card = counts.get(Kind::IdCard);
        self.summary.bank_card = counts.get(Kind::BankCard);
        self.summary.phone = counts.get(Kind::Phone);
        self.summary.email = counts.get(Kind::Email);
    }

    /// 命中总数（含被截断的明细，以摘要计数为准）。
    pub fn findings_total(&self) -> usize {
        self.summary.id_card + self.summary.bank_card + self.summary.phone + self.summary.email
    }

    pub fn to_markdown(&self) -> String {
        let mut s = String::new();
        s.push_str("# pii-scan 识别报告\n\n");
        s.push_str(&format!("- 扫描根路径：`{}`\n", self.scan.root));
        s.push_str(&format!("- 开始时间：{}\n", self.scan.started_at));
        s.push_str(&format!("- 耗时：{} ms\n", self.scan.duration_ms));
        s.push_str(&format!(
            "- 扫描文件：{}（跳过 {}）\n",
            self.scan.files_scanned, self.scan.files_skipped
        ));
        s.push_str(&format!("- 扫描字节：{}\n\n", self.scan.bytes_scanned));

        s.push_str("| 类型 | 命中数 |\n| --- | ---: |\n");
        for kind in Kind::ALL {
            let n = match kind {
                Kind::IdCard => self.summary.id_card,
                Kind::BankCard => self.summary.bank_card,
                Kind::Phone => self.summary.phone,
                Kind::Email => self.summary.email,
            };
            s.push_str(&format!(
                "| {} ({}) | {} |\n",
                kind.label_zh(),
                kind.as_str(),
                n
            ));
        }
        if self.summary.truncated {
            s.push_str("\n> 命中过多，明细已截断（摘要计数为完整统计）。\n");
        }

        if !self.findings.is_empty() {
            s.push_str("\n## 命中明细\n\n| 文件 | 行 | 类型 | 置信度 | 脱敏值 |\n| --- | ---: | --- | --- | --- |\n");
            for f in &self.findings {
                s.push_str(&format!(
                    "| {} | {} | {} | {} | `{}` |\n",
                    escape_md(&f.file),
                    f.line,
                    f.kind.as_str(),
                    f.confidence.as_str(),
                    f.masked
                ));
            }
        }

        if !self.skipped.is_empty() {
            s.push_str("\n## 跳过文件\n\n| 文件 | 原因 |\n| --- | --- |\n");
            for s0 in &self.skipped {
                s.push_str(&format!("| {} | {} |\n", escape_md(&s0.file), s0.reason));
            }
        }
        s
    }
}

fn escape_md(s: &str) -> String {
    s.replace('|', "\\|")
}

/// 原子写：先写同目录临时文件，再 rename，中断不会留下半个报告。
pub fn write_report(path: &Path, format: ReportFormat, report: &Report, force: bool) -> Result<()> {
    if path.exists() && !force {
        return Err(ScanError::ReportExists(path.to_path_buf()));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    std::fs::create_dir_all(parent).map_err(|e| ScanError::io(parent, e))?;

    let mut out =
        AtomicFile::create_in(parent, "pii-report").map_err(|e| ScanError::io(parent, e))?;

    {
        let file = out.file_mut();
        match format {
            ReportFormat::Json => {
                serde_json::to_writer_pretty(&mut *file, report)
                    .map_err(|e| ScanError::RuleParse(format!("报告序列化失败：{e}")))?;
                file.write_all(b"\n").map_err(|e| ScanError::io(path, e))?;
            }
            ReportFormat::Md => {
                file.write_all(report.to_markdown().as_bytes())
                    .map_err(|e| ScanError::io(path, e))?;
            }
        }
        file.flush().map_err(|e| ScanError::io(path, e))?;
    }

    out.persist(path).map_err(|e| ScanError::io(path, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_merge() {
        let mut c = Counts::default();
        c.add(Kind::Phone);
        c.add(Kind::Phone);
        c.add(Kind::Email);
        let mut d = Counts::default();
        d.add(Kind::IdCard);
        c.merge(&d);
        assert_eq!(c.get(Kind::Phone), 2);
        assert_eq!(c.get(Kind::Email), 1);
        assert_eq!(c.get(Kind::IdCard), 1);
        assert_eq!(c.total(), 4);
    }

    #[test]
    fn markdown_contains_sections() {
        let mut r = Report::new("E:\\work".into(), "2026-12-09T16:15:00+08:00".into(), 12);
        r.set_counts(&Counts([1, 0, 2, 0]));
        r.findings.push(Finding {
            file: "a.csv".into(),
            line: 3,
            kind: Kind::Phone,
            confidence: Confidence::High,
            masked: "138****5678".into(),
        });
        let md = r.to_markdown();
        assert!(md.contains("pii-scan 识别报告"));
        assert!(md.contains("138****5678"));
        assert!(md.contains("a.csv"));
    }

    #[test]
    fn json_shape() {
        let r = Report::new("root".into(), "t".into(), 1);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["tool"]["name"], "pii-scan");
        assert_eq!(v["scan"]["filesScanned"], 0);
        assert_eq!(v["summary"]["bankCard"], 0);
        assert!(v["findings"].as_array().unwrap().is_empty());
    }
}
