//! 目录遍历与文件过滤（glob / 目录黑名单 / 符号链接策略）。
//!
//! 只用标准库 `read_dir` 递归，避免引入额外 crate；排序保证输出可复现。

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

use crate::error::{Result, ScanError};

/// 默认不进入的目录（构建产物、依赖、VCS 元数据）
pub const DEFAULT_SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".idea",
    ".gradle",
    ".next",
    "dist",
    "build",
    "vendor",
];

/// 目录递归深度上限（防止异常目录结构导致爆栈）
const MAX_DEPTH: usize = 64;

#[derive(Debug)]
pub struct Walker {
    includes: Option<GlobSet>,
    excludes: Option<GlobSet>,
}

impl Walker {
    pub fn new(include: &[String], exclude: &[String]) -> Result<Self> {
        Ok(Self {
            includes: build(include)?,
            excludes: build(exclude)?,
        })
    }

    /// 收集待扫描文件（升序）。
    pub fn collect(&self, root: &Path, follow_links: bool) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut visited: HashSet<PathBuf> = HashSet::new();
        self.walk(root, root, follow_links, &mut visited, 0, &mut out);
        out.sort();
        out
    }

    fn walk(
        &self,
        root: &Path,
        dir: &Path,
        follow_links: bool,
        visited: &mut HashSet<PathBuf>,
        depth: usize,
        out: &mut Vec<PathBuf>,
    ) {
        if depth > MAX_DEPTH {
            tracing::warn!(dir = %dir.display(), "目录层级过深，停止递归");
            return;
        }

        if follow_links {
            // 软链可能成环：按真实路径去重
            if let Ok(canon) = dir.canonicalize() {
                if !visited.insert(canon) {
                    tracing::debug!(dir = %dir.display(), "目录已访问（软链环），跳过");
                    return;
                }
            }
        }

        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(dir = %dir.display(), %e, "读取目录失败");
                return;
            }
        };

        let mut items: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        items.sort_by_key(|e| e.file_name());

        for entry in items {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();

            if file_type.is_symlink() && !follow_links {
                tracing::debug!(path = %path.display(), "跳过符号链接");
                continue;
            }

            if self.excluded(&rel, &name) {
                continue;
            }

            // 跟随软链时判断真实类型，避免把软链目录当文件
            let is_dir = if file_type.is_symlink() {
                match std::fs::metadata(&path) {
                    Ok(m) => m.is_dir(),
                    Err(_) => continue,
                }
            } else {
                file_type.is_dir()
            };

            if is_dir {
                if DEFAULT_SKIP_DIRS.iter().any(|d| name == *d) {
                    continue;
                }
                self.walk(root, &path, follow_links, visited, depth + 1, out);
            } else if (file_type.is_file() || file_type.is_symlink()) && self.included(&rel, &name)
            {
                out.push(path);
            }
        }
    }

    fn included(&self, rel: &Path, name: &str) -> bool {
        match &self.includes {
            None => true,
            Some(inc) => inc.is_match(rel) || inc.is_match(name),
        }
    }

    fn excluded(&self, rel: &Path, name: &str) -> bool {
        match &self.excludes {
            None => false,
            Some(ex) => ex.is_match(rel) || ex.is_match(name),
        }
    }
}

fn build(patterns: &[String]) -> Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let glob = GlobBuilder::new(p)
            // `*` 也匹配路径分隔符：`--include *.csv` 能命中子目录里的 csv
            .literal_separator(false)
            .build()
            .map_err(|e| ScanError::RuleInvalid {
                rule: p.clone(),
                reason: format!("glob 非法：{e}"),
            })?;
        b.add(glob);
    }
    b.build().map(Some).map_err(|e| ScanError::RuleInvalid {
        rule: "<globset>".into(),
        reason: e.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, body: &str) {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, body).unwrap();
    }

    #[test]
    fn collects_and_skips() {
        let dir = crate::testing::tmpdir("walk");
        let root = dir.as_path();
        write(&root.join("a.csv"), "x");
        write(&root.join("sub/b.log"), "x");
        write(&root.join("target/skip.csv"), "x");
        write(&root.join("node_modules/m.js"), "x");

        let w = Walker::new(&[], &[]).unwrap();
        let files = w.collect(root, false);
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert!(names.contains(&"a.csv".to_string()));
        assert!(names.contains(&"b.log".to_string()));
        assert!(!names.contains(&"skip.csv".to_string()));
        assert!(!names.contains(&"m.js".to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn include_filter() {
        let dir = crate::testing::tmpdir("walk-inc");
        let root = dir.as_path();
        write(&root.join("a.csv"), "x");
        write(&root.join("b.txt"), "x");
        write(&root.join("sub/c.csv"), "x");

        let w = Walker::new(&["*.csv".to_string()], &[]).unwrap();
        let files = w.collect(root, false);
        assert_eq!(files.len(), 2, "应包含子目录中的 csv: {files:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn exclude_filter() {
        let dir = crate::testing::tmpdir("walk-exc");
        let root = dir.as_path();
        write(&root.join("a.csv"), "x");
        write(&root.join("b.csv"), "x");

        let w = Walker::new(&[], &["b.csv".to_string()]).unwrap();
        let files = w.collect(root, false);
        assert_eq!(files.len(), 1);
        assert!(files[0].ends_with("a.csv"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bad_glob_rejected() {
        assert!(Walker::new(&["[".to_string()], &[]).is_err());
    }
}
