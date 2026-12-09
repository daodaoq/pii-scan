//! pii-scan —— 流式敏感数据扫描与脱敏库。
//!
//! 设计要点：
//! * 全流式：任何路径都不 `read_to_string()` 整个文件，内存与文件大小无关；
//! * 检测与脱敏分离：`detect` 只找位置，`mask` 只按位置替换，脱敏保持**等长**；
//! * 字节级改写：替换字符全部落在 ASCII 区间，因此 CSV/JSON 的引号、逗号、
//!   CRLF 语义在脱敏后保持不变（无需重新序列化）；
//! * 无 unsafe：业务代码 `#![forbid(unsafe_code)]`。

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod atomic;
pub mod cli;
pub mod config;
pub mod detect;
pub mod engine;
pub mod error;
pub mod mask;
pub mod progress;
pub mod read;
pub mod report;
pub mod timeutil;
pub mod walk;

pub use detect::{Confidence, DetectorSet, Found, Kind};

#[cfg(test)]
pub mod testing {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// 测试用临时目录（同进程唯一），调用方负责最终清理。
    pub fn tmpdir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pii-scan-test-{tag}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建测试临时目录失败");
        dir
    }
}
