//! 进度：只在 stderr 是 TTY 且未 `--quiet` 时输出；重定向到文件时自动静默。
//!
//! 自己实现而不用 indicatif：只需要「已完成 / 总数」这一个维度，
//! 少一个依赖就少一份构建与安全面。

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug)]
pub struct Progress {
    enabled: bool,
    total: u64,
    done: AtomicU64,
    started: Instant,
}

impl Progress {
    pub fn new(total: u64, quiet: bool) -> Self {
        Self {
            enabled: !quiet && std::io::stderr().is_terminal() && total > 0,
            total,
            done: AtomicU64::new(0),
            started: Instant::now(),
        }
    }

    /// 完成一个单位（线程安全）。
    pub fn inc(&self) {
        if !self.enabled {
            return;
        }
        let done = self.done.fetch_add(1, Ordering::Relaxed) + 1;
        // 每 50 个刷一次，避免频繁写 stderr 拖慢扫描
        if done % 50 == 0 || done == self.total {
            let mut err = std::io::stderr();
            let _ = write!(err, "\r  进度 {done}/{}", self.total);
            let _ = err.flush();
        }
    }

    pub fn finish(&self) {
        if !self.enabled {
            return;
        }
        let done = self.done.load(Ordering::Relaxed);
        let ms = self.started.elapsed().as_millis();
        let mut err = std::io::stderr();
        let _ = write!(err, "\r  进度 {done}/{}（{} ms）\n", self.total, ms);
        let _ = err.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_disables_output() {
        let p = Progress::new(10, true);
        assert!(!p.enabled);
        p.inc();
        p.finish();
        assert_eq!(p.done.load(Ordering::Relaxed), 0, "quiet 时不计数");
    }

    #[test]
    fn empty_total_disables_output() {
        assert!(!Progress::new(0, false).enabled);
    }
}
