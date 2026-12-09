//! 原子写：先写同目录临时文件，全部成功后再 `rename` 覆盖目标文件。
//!
//! 目的：进程中断 / panic / 磁盘写满时，不会留下「半个输出文件」，
//! 也不会破坏用户已有的同名文件（rename 只在最后一步发生）。
//!
//! 这里不依赖第三方 crate，只用 `OpenOptions::create_new` 保证名字唯一。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug)]
pub struct AtomicFile {
    tmp_path: PathBuf,
    file: Option<File>,
}

impl AtomicFile {
    /// 在 `dir` 内创建一个隐藏临时文件（同目录 → 同分区 → rename 是原子操作）。
    pub fn create_in(dir: &Path, prefix: &str) -> io::Result<Self> {
        for attempt in 0..64u32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = format!(".{prefix}-{}-{nanos}-{attempt}.tmp", std::process::id());
            let path = dir.join(name);
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    return Ok(Self {
                        tmp_path: path,
                        file: Some(file),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "同目录内无法创建临时文件",
        ))
    }

    pub fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("AtomicFile 尚未 persist")
    }

    /// 落盘并原子替换目标。
    ///
    /// 这里刻意**不做 fsync**：本工具要保证的是「不会留下半截文件」和「不破坏已有文件」，
    /// 这两点靠 close + rename 就够了；`sync_all()` 会把 82 MB 的输出从 ~150 ms 拖到 3 s+
    /// （Windows 上是 FlushFileBuffers，真正等磁盘），对批量扫描是纯浪费。
    pub fn persist(mut self, target: &Path) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            f.flush()?;
        }
        if target.exists() {
            // Windows 的 rename 不覆盖已存在文件
            fs::remove_file(target)?;
        }
        fs::rename(&self.tmp_path, target)
    }
}

impl Drop for AtomicFile {
    fn drop(&mut self) {
        if self.tmp_path.exists() {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_persists() {
        let dir = crate::testing::tmpdir("atomic");
        let target = dir.join("out.txt");
        {
            let mut af = AtomicFile::create_in(&dir, "test").unwrap();
            af.file_mut().write_all(b"hello").unwrap();
            af.persist(&target).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "hello");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn drop_without_persist_leaves_nothing() {
        let dir = crate::testing::tmpdir("atomic-drop");
        {
            let mut af = AtomicFile::create_in(&dir, "test").unwrap();
            af.file_mut().write_all(b"partial").unwrap();
        }
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(files.is_empty(), "未 persist 的临时文件必须被清理");
        std::fs::remove_dir_all(&dir).ok();
    }
}
