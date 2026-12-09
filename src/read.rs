//! 分块读取、按行切分与编码探测。
//!
//! 关键约束：**内存恒定**。这里不用 `read_to_string`、不用 mmap，
//! 用固定大小 chunk 读取 + 单行缓冲，且单行长度有硬上限，超长行会被强制切块。
//!
//! 两个容易被忽略的点：
//! 1. 按 `\n` 切行是**在字节层**做的，不是在 `char` 层：UTF-8 与 GB18030 的多字节
//!    序列里都不会出现 `0x0A`，所以按字节切一定不会切坏一个汉字（对比 Java 里按
//!    `Reader.readLine()` 逐字符扫描，这里省掉了整行的字符解码开销）；
//! 2. 返回的 `&[u8]` 借用自扫描器内部缓冲（零拷贝）。借用期间不能再调用 `next_line`，
//!    这一点由编译器强制——Java 里同样的写法要靠人记住。

use std::borrow::Cow;
use std::io::{self, Read};

use encoding_rs::GB18030;

/// 读块大小（64 KiB，兼顾 syscall 次数与缓存命中）
pub const CHUNK: usize = 64 * 1024;
/// 单行硬上限：超过就强制切块处理，避免单行撑爆内存
pub const MAX_LINE: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Line<'a> {
    /// 行内容（不含 `\n`；若源文件是 CRLF，末尾会保留 `\r`）
    pub bytes: &'a [u8],
    /// 该行在源文件中是否以 `\n` 结束
    pub terminated: bool,
}

impl Line<'_> {
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// 流式行扫描器：逐行借用内部缓冲，零额外分配。
#[derive(Debug)]
pub struct LineScanner<R> {
    reader: R,
    pending: Vec<u8>,
    start: usize,
    eof: bool,
    max_line: usize,
}

impl<R: Read> LineScanner<R> {
    pub fn new(reader: R) -> Self {
        Self::with_max_line(reader, MAX_LINE)
    }

    pub fn with_max_line(reader: R, max_line: usize) -> Self {
        Self {
            reader,
            pending: Vec::with_capacity(CHUNK),
            start: 0,
            eof: false,
            max_line: max_line.max(1024),
        }
    }

    /// 下一行；返回 `None` 表示读到文件尾。
    ///
    /// 返回值借用 `self.pending`，所以方法的 `&mut self` 会在整个返回值生命周期内被"冻结"。
    pub fn next_line(&mut self) -> io::Result<Option<Line<'_>>> {
        loop {
            // 1) 缓冲里已有换行 → 直接切出来返回（热路径，无内存分配）
            if let Some(rel) = memchr::memchr(b'\n', &self.pending[self.start..]) {
                let end = self.start + rel;
                let line = Line {
                    bytes: &self.pending[self.start..end],
                    terminated: true,
                };
                self.start = end + 1;
                return Ok(Some(line));
            }

            // 2) 单行超过上限（例如一个 10 GB 的 JSON 全在一行）→ 强制切块，
            //    宁可把一行拆成多块处理，也不能让内存随文件增长
            if self.pending.len() - self.start >= self.max_line {
                let end = self.start + self.max_line;
                let line = Line {
                    bytes: &self.pending[self.start..end],
                    terminated: false,
                };
                self.start = end;
                return Ok(Some(line));
            }

            // 3) 文件尾：把剩余字节作为最后一行（可能没有换行符）
            if self.eof {
                if self.start < self.pending.len() {
                    let line = Line {
                        bytes: &self.pending[self.start..],
                        terminated: false,
                    };
                    self.start = self.pending.len();
                    return Ok(Some(line));
                }
                return Ok(None);
            }

            // 4) 回收已消费的前缀，避免缓冲随文件增长（copy_within 是安全 API，无 unsafe）
            if self.start > 0 {
                self.pending.copy_within(self.start.., 0);
                let len = self.pending.len();
                self.pending.truncate(len - self.start);
                self.start = 0;
            }

            // 5) 继续读一个固定大小的 chunk
            let mut buf = [0u8; CHUNK];
            let n = self.reader.read(&mut buf)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.pending.extend_from_slice(&buf[..n]);
            }
        }
    }
}

/// 一行文本的解码结果。
#[derive(Debug)]
pub enum Decoded<'a> {
    /// 合法 UTF-8（绝大多数情况，零拷贝）
    Utf8(&'a str),
    /// 非 UTF-8，已按 GB18030 解码（脱敏后需按原编码写回）
    Gb18030(Cow<'a, str>),
}

impl<'a> Decoded<'a> {
    pub fn text(&self) -> &str {
        match self {
            Decoded::Utf8(s) => s,
            Decoded::Gb18030(c) => c,
        }
    }

    pub fn is_utf8(&self) -> bool {
        matches!(self, Decoded::Utf8(_))
    }
}

/// 先按 UTF-8 解码，失败再按 GB18030（GBK 的超集）。
pub fn decode_line(bytes: &[u8]) -> Decoded<'_> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Decoded::Utf8(s),
        Err(_) => {
            let (cow, _, _) = GB18030.decode(bytes);
            Decoded::Gb18030(cow)
        }
    }
}

/// 把文本按 GB18030 编码回去。
pub fn encode_gb18030(s: &str) -> Cow<'_, [u8]> {
    let (cow, _, _) = GB18030.encode(s);
    cow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(input: &[u8]) -> Vec<(Vec<u8>, bool)> {
        let mut sc = LineScanner::new(input);
        let mut out = Vec::new();
        while let Some(l) = sc.next_line().unwrap() {
            out.push((l.bytes.to_vec(), l.terminated));
        }
        out
    }

    #[test]
    fn splits_basic() {
        let got = collect(b"a\nbb\n");
        assert_eq!(got, vec![(b"a".to_vec(), true), (b"bb".to_vec(), true)]);
    }

    #[test]
    fn keeps_crlf() {
        let got = collect(b"a\r\nb\r\n");
        assert_eq!(got[0].0, b"a\r");
        assert_eq!(got[1].0, b"b\r");
    }

    #[test]
    fn no_trailing_newline() {
        let got = collect(b"a\nb");
        assert_eq!(got.len(), 2);
        assert_eq!(got[1], (b"b".to_vec(), false));
    }

    #[test]
    fn empty_file() {
        assert!(collect(b"").is_empty());
    }

    #[test]
    fn only_newlines() {
        assert_eq!(collect(b"\n\n"), vec![(vec![], true), (vec![], true)]);
    }

    #[test]
    fn forces_split_for_huge_line() {
        let body = b"x".repeat(5000);
        let mut sc = LineScanner::with_max_line(&body[..], 1024);
        let mut count = 0;
        while let Some(_l) = sc.next_line().unwrap() {
            count += 1;
        }
        assert!(count >= 5, "超长行应被强制切块，实际 {count} 块");
    }

    #[test]
    fn decodes_gbk() {
        // "中文" 的 GBK 编码
        let bytes = [0xD6u8, 0xD0, 0xCE, 0xC4];
        let d = decode_line(&bytes);
        assert_eq!(d.text(), "中文");
        assert!(!d.is_utf8());
        assert_eq!(&*encode_gb18030(d.text()), &bytes);
    }

    #[test]
    fn ascii_is_utf8() {
        let d = decode_line(b"13812345678");
        assert!(d.is_utf8());
    }
}
