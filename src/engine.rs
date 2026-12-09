//! 扫描编排：单文件模式 / 目录模式、流式扫描、原子写、报告聚合。

use std::fs::{self, File};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use rayon::prelude::*;

use crate::atomic::AtomicFile;
use crate::cli::{MaskStrategyArg, ScanArgs};
use crate::config;
use crate::detect::{Confidence, DetectorSet, Found};
use crate::error::ScanError;
use crate::mask::Masker;
use crate::progress::Progress;
use crate::read::{LineScanner, decode_line, encode_gb18030};
use crate::report::{Counts, Finding, Report, Skipped};
use crate::timeutil::Stamp;
use crate::walk::Walker;

/// 单文件最多记录的命中条数（超出只计数，不记录明细）
pub const MAX_FINDINGS_PER_FILE: usize = 2_000;
/// 报告总明细上限
pub const MAX_FINDINGS_TOTAL: usize = 100_000;

#[derive(Debug)]
pub struct Outcome {
    pub exit_code: u8,
}

/// 单个文件的扫描结果。
#[derive(Debug, Default)]
pub struct FileResult {
    /// 报告中展示的相对路径（统一用 `/` 分隔）
    pub rel: String,
    pub bytes: u64,
    pub counts: Counts,
    pub findings: Vec<Finding>,
    pub truncated: bool,
    /// 跳过原因：binary / tooLarge / io
    pub skip: Option<&'static str>,
    /// 是否发生过 IO 失败（影响退出码 3）
    pub io_failed: bool,
    /// 非 UTF-8 行脱敏后长度不一致、保守写回原文的次数
    pub reencode_mismatch: u64,
}

pub struct Engine {
    set: DetectorSet,
    masker: Masker,
    min_confidence: Confidence,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("set", &self.set)
            .field("masker", &self.masker)
            .field("min_confidence", &self.min_confidence)
            .finish()
    }
}

impl Engine {
    pub fn new(args: &ScanArgs) -> Result<Self> {
        let rules = match &args.rules {
            Some(p) => config::load_rules(p)?,
            None => crate::detect::RuleSet::default(),
        };
        let set = DetectorSet::from_rules(&rules);

        let masker = match args.mask_strategy {
            MaskStrategyArg::Partial => Masker::partial(),
            MaskStrategyArg::Hmac => {
                let path = args.hmac_key_file.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("--mask-strategy hmac 需要同时提供 --hmac-key-file")
                })?;
                let key = fs::read(path)
                    .with_context(|| format!("读取 HMAC 密钥失败：{}", path.display()))?;
                if key.is_empty() {
                    bail!("HMAC 密钥文件为空：{}", path.display());
                }
                Masker::hmac(key)
            }
        };

        Ok(Self {
            set,
            masker,
            min_confidence: args.min_confidence.into(),
        })
    }

    // ---------------------------------------------------------------- 扫描

    fn scan_file(
        &self,
        input: &Path,
        output: Option<&Path>,
        rel: &str,
        max_size: Option<u64>,
    ) -> FileResult {
        let mut res = FileResult {
            rel: rel.to_string(),
            ..Default::default()
        };

        let mut file = match File::open(input) {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(path = %input.display(), %e, "打开文件失败");
                res.skip = Some("io");
                res.io_failed = true;
                return res;
            }
        };

        res.bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        if let Some(limit) = max_size {
            if res.bytes > limit {
                tracing::debug!(path = %input.display(), bytes = res.bytes, "超过单文件上限，跳过");
                res.skip = Some("tooLarge");
                return res;
            }
        }

        // 二进制判定：前 4 KiB 出现 NUL 字节即视为二进制
        let mut head = [0u8; 4096];
        let n = file.read(&mut head).unwrap_or(0);
        if head[..n].contains(&0u8) {
            tracing::debug!(path = %input.display(), "判定为二进制，跳过");
            res.skip = Some("binary");
            return res;
        }
        if let Err(e) = file.seek(SeekFrom::Start(0)) {
            tracing::warn!(path = %input.display(), %e, "回读文件失败");
            res.skip = Some("io");
            res.io_failed = true;
            return res;
        }

        let mut tmp = match output {
            None => None,
            // 两阶段写：先在同目录建临时文件，全部成功后再 rename 到目标。
            // 中断/panic/磁盘满都不会留下半个输出文件，也不会破坏用户已有文件。
            Some(path) => {
                let parent = parent_dir(path);
                match AtomicFile::create_in(parent, "pii-scan") {
                    Ok(t) => Some(t),
                    Err(e) => {
                        tracing::warn!(path = %parent.display(), %e, "创建临时文件失败");
                        res.skip = Some("io");
                        res.io_failed = true;
                        return res;
                    }
                }
            }
        };

        if let Err(e) = self.stream_lines(file, tmp.as_mut(), rel, &mut res) {
            // 临时文件随 tmp 析构自动删除，不会留下半截输出
            tracing::warn!(path = %input.display(), %e, "读取失败");
            res.skip = Some("io");
            res.io_failed = true;
            return res;
        }

        if let (Some(af), Some(path)) = (tmp, output) {
            match af.persist(path) {
                Ok(()) => inherit_permissions(input, path),
                Err(e) => {
                    tracing::warn!(path = %path.display(), %e, "写入输出文件失败");
                    res.skip = Some("io");
                    res.io_failed = true;
                }
            }
        }

        res
    }

    /// 流式处理：读一行 → 检测 → 脱敏 → 写一行，内存占用与文件大小无关。
    fn stream_lines(
        &self,
        file: File,
        out: Option<&mut AtomicFile>,
        rel: &str,
        res: &mut FileResult,
    ) -> std::io::Result<()> {
        let mut scanner = LineScanner::new(file);
        let mut writer = out.map(|af| BufWriter::with_capacity(64 * 1024, af.file_mut()));
        let mut masked: Vec<u8> = Vec::with_capacity(256);
        // 复用同一块命中缓冲：百万行也只分配一次
        let mut founds: Vec<Found> = Vec::with_capacity(8);
        let mut line_no = 0usize;

        while let Some(line) = scanner.next_line()? {
            line_no += 1;
            // 解码：绝大多数行是 UTF-8（零拷贝）；GBK 行才走 encoding_rs 解码
            let decoded = decode_line(line.bytes);
            let text = decoded.text();

            self.set.detect_into(text, &mut founds);
            // 按 --min-confidence 过滤：低于阈值的命中既不进报告、也不脱敏，
            // 保证「报告里出现的 = 脱敏时处理过的」
            if self.min_confidence != Confidence::Low {
                founds.retain(|f| f.confidence.meets(self.min_confidence));
            }

            for f in &founds {
                res.counts.add(f.kind);
                if res.findings.len() < MAX_FINDINGS_PER_FILE {
                    res.findings.push(Finding {
                        file: rel.to_string(),
                        line: line_no,
                        kind: f.kind,
                        confidence: f.confidence,
                        masked: self.masker.mask_value(f.kind, &text[f.start..f.end]),
                    });
                } else {
                    res.truncated = true;
                }
            }

            let Some(w) = writer.as_mut() else {
                continue;
            };

            if founds.is_empty() {
                // 快路径：没有命中就把原始字节原样透传（连重编码都省掉）
                w.write_all(line.bytes)?;
            } else {
                self.masker.apply(text, &founds, &mut masked);
                if decoded.is_utf8() {
                    w.write_all(&masked)?;
                } else {
                    // 非 UTF-8：按原编码写回；长度不一致时保守写原文（绝不写坏字节）。
                    // 只要命中的都是 ASCII 数字/字母，替换后长度必然相等，
                    // 所以这里的分支实际上极少触发，是给「自定义正则匹配到多字节字符」兜底的。
                    let masked_str =
                        std::str::from_utf8(&masked).expect("掩码结果由 &str 生成，必然合法");
                    let encoded = encode_gb18030(masked_str);
                    if encoded.len() == line.bytes.len() {
                        w.write_all(&encoded)?;
                    } else {
                        w.write_all(line.bytes)?;
                        res.reencode_mismatch += 1;
                    }
                }
            }

            if line.terminated {
                w.write_all(b"\n")?;
            }
        }

        if let Some(w) = writer.as_mut() {
            w.flush()?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ 模式入口

    fn run_file(&self, args: &ScanArgs) -> Result<(Report, Vec<FileResult>, Option<PathBuf>)> {
        let input = args.path.clone();
        let out = if args.no_mask || args.dry_run {
            None
        } else {
            Some(masked_path(&input, &args.suffix))
        };

        if let Some(o) = &out {
            if o.exists() && !args.force {
                return Err(ScanError::OutputExists(o.clone()).into());
            }
        }

        let rel = input
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| input.display().to_string());

        // 单文件模式不设大小上限：显式指定的 10 GB 日志也要能扫
        let res = self.scan_file(&input, out.as_deref(), &rel, None);

        let results = vec![res];
        let mut report = Report::new(input.display().to_string(), Stamp::now().iso8601(), 0);
        fill_report(&mut report, &results, 0);
        Ok((report, results, out))
    }

    fn run_dir(&self, args: &ScanArgs) -> Result<(Report, Vec<FileResult>, Option<PathBuf>)> {
        let root = args.path.clone();
        let walker = Walker::new(&args.include, &args.exclude)?;
        let files = walker.collect(&root, args.follow_links);
        if files.is_empty() {
            tracing::warn!(root = %root.display(), "目录内没有可扫描的文件");
        }

        let out_dir = if args.no_mask || args.dry_run {
            None
        } else {
            let d = dir_output_path(&root, &args.suffix)?;
            if d.exists() && !args.force {
                return Err(ScanError::OutputExists(d).into());
            }
            fs::create_dir_all(&d).map_err(|e| ScanError::io(&d, e))?;
            Some(d)
        };

        let progress = Progress::new(files.len() as u64, args.quiet);

        // 并行模型：**文件级**并行，每个文件内部串行。
        // 理由：文件数通常远大于核数，这样既吃满多核，又保住「单文件内存恒定」；
        // 若改成文件内并行，就必须把整块数据读进内存，10 GB 文件直接 OOM。
        // rayon 用 `par_iter()` 一行就能并行，`Send/Sync` 由编译器检查，不会像手写
        // 线程池那样出现数据竞争。
        let results: Vec<FileResult> = files
            .par_iter()
            .map(|p| {
                let rel_path = p.strip_prefix(&root).unwrap_or(p);
                let rel = rel_path.to_string_lossy().replace('\\', "/");
                let out = out_dir.as_ref().map(|d| {
                    let target = d.join(rel_path);
                    if let Some(parent) = target.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    target
                });
                let r = self.scan_file(p, out.as_deref(), &rel, Some(args.max_file_size));
                progress.inc();
                r
            })
            .collect();

        progress.finish();

        let mut report = Report::new(root.display().to_string(), Stamp::now().iso8601(), 0);
        fill_report(&mut report, &results, 0);
        Ok((report, results, out_dir))
    }
}

/// 聚合：计数、文件数、明细（带上限截断）、跳过清单。
fn fill_report(report: &mut Report, results: &[FileResult], duration_ms: u64) {
    let mut counts = Counts::default();
    let mut findings: Vec<Finding> = Vec::new();
    let mut skipped: Vec<Skipped> = Vec::new();
    let mut bytes = 0u64;
    let mut scanned = 0usize;
    let mut truncated = false;

    for r in results {
        counts.merge(&r.counts);
        bytes += r.bytes;
        if r.skip.is_none() {
            scanned += 1;
        }
        if let Some(reason) = r.skip {
            skipped.push(Skipped {
                file: r.rel.clone(),
                reason,
            });
        }
        truncated |= r.truncated;
        for f in &r.findings {
            if findings.len() < MAX_FINDINGS_TOTAL {
                findings.push(f.clone());
            } else {
                truncated = true;
            }
        }
    }

    report.scan.files_scanned = scanned;
    report.scan.files_skipped = skipped.len();
    report.scan.bytes_scanned = bytes;
    report.scan.duration_ms = duration_ms;
    report.set_counts(&counts);
    report.summary.truncated = truncated;
    report.findings = findings;
    report.skipped = skipped;
}

// ---------------------------------------------------------------- 顶层入口

pub fn execute(args: &ScanArgs) -> Result<Outcome> {
    if !args.path.exists() {
        bail!("路径不存在：{}", args.path.display());
    }
    if !args.path.is_file() && !args.path.is_dir() {
        bail!("只支持普通文件或目录：{}", args.path.display());
    }

    let engine = Engine::new(args)?;
    let started = Instant::now();
    let stamp = Stamp::now();

    if let Some(rp) = &args.report {
        if !args.force && !args.dry_run && rp.exists() {
            return Err(ScanError::ReportExists(rp.clone()).into());
        }
    }

    if let Some(n) = args.threads {
        // 只能在进程内设置一次；失败说明已初始化，忽略即可
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(n.max(1))
            .build_global();
    }

    let (mut report, results, out) = if args.path.is_dir() {
        engine.run_dir(args)?
    } else {
        engine.run_file(args)?
    };

    let elapsed = started.elapsed().as_millis() as u64;
    report.scan.started_at = stamp.iso8601();
    report.scan.duration_ms = elapsed;

    if let (Some(rp), false) = (&args.report, args.dry_run) {
        crate::report::write_report(rp, args.format, &report, args.force)?;
    }

    print_console(args, &report, &results, out.as_deref());

    let io_failed = results.iter().any(|r| r.io_failed);
    let total = report.findings_total();

    let exit_code = if args.fail_on_findings && total > 0 {
        1
    } else if io_failed {
        3
    } else {
        0
    };

    Ok(Outcome { exit_code })
}

fn print_console(args: &ScanArgs, report: &Report, results: &[FileResult], out: Option<&Path>) {
    println!(
        "扫描 {} 个文件 / {}（跳过 {}），命中 {} 处：身份证 {} · 银行卡 {} · 手机号 {} · 邮箱 {}，耗时 {} ms",
        report.scan.files_scanned,
        human_bytes(report.scan.bytes_scanned),
        report.scan.files_skipped,
        report.findings_total(),
        report.summary.id_card,
        report.summary.bank_card,
        report.summary.phone,
        report.summary.email,
        report.scan.duration_ms,
    );

    if args.quiet {
        return;
    }

    if args.dry_run {
        println!("dry-run：未写入任何文件");
    } else if args.no_mask {
        println!("--no-mask：未生成脱敏副本");
    } else if let Some(p) = out {
        println!("输出：{}", p.display());
    }

    if report.summary.truncated {
        println!("注意：命中过多，报告明细已截断（摘要计数为完整统计）");
    }

    let mut per_file: Vec<(usize, &str)> = results
        .iter()
        .map(|r| (r.counts.total(), r.rel.as_str()))
        .filter(|(n, _)| *n > 0)
        .collect();
    per_file.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));

    if per_file.is_empty() {
        return;
    }

    if args.verbose > 0 {
        println!("各文件命中数：");
        for (n, rel) in &per_file {
            println!("  {n:>6}  {rel}");
        }
    } else {
        println!("命中最多的文件：");
        for (n, rel) in per_file.iter().take(5) {
            println!("  {n:>6}  {rel}");
        }
    }
}

// ---------------------------------------------------------------- 路径工具

/// `a.csv` → `a.masked.csv`；`app.log` → `app.masked.log`；`config` → `config.masked`
pub fn masked_path(input: &Path, suffix: &str) -> PathBuf {
    let file_name = input
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let stem = input
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| file_name.clone());

    let new_name = match input.extension() {
        Some(ext) => format!("{stem}{suffix}.{}", ext.to_string_lossy()),
        None => format!("{stem}{suffix}"),
    };

    match input.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(new_name),
        _ => PathBuf::from(new_name),
    }
}

/// `<目录名>.masked.<时间戳>`，与源目录同级。
pub fn dir_output_path(root: &Path, suffix: &str) -> Result<PathBuf> {
    let parent = parent_dir(root).to_path_buf();
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or_else(|| ScanError::NoParent(root.to_path_buf()))?;
    let stamp = Stamp::now();
    Ok(parent.join(format!("{name}{suffix}.{}", stamp.compact())))
}

fn parent_dir(p: &Path) -> &Path {
    match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0usize;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

#[cfg(unix)]
fn inherit_permissions(src: &Path, dst: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(src) {
        let mode = meta.permissions().mode();
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(mode));
    }
}

#[cfg(not(unix))]
fn inherit_permissions(_src: &Path, _dst: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_paths() {
        assert_eq!(
            masked_path(Path::new("E:\\work\\data\\customers.csv"), ".masked"),
            PathBuf::from("E:\\work\\data\\customers.masked.csv")
        );
        assert_eq!(
            masked_path(Path::new("app.log"), ".masked"),
            PathBuf::from("app.masked.log")
        );
        assert_eq!(
            masked_path(Path::new("config"), ".masked"),
            PathBuf::from("config.masked")
        );
        assert_eq!(
            masked_path(Path::new("a.csv"), ".safe"),
            PathBuf::from("a.safe.csv")
        );
    }

    #[test]
    fn dir_output_naming() {
        let p = dir_output_path(Path::new("E:\\work\\demo-app"), ".masked").unwrap();
        let s = p.to_string_lossy();
        assert!(s.contains("demo-app.masked."), "实际：{s}");
    }

    #[test]
    fn bytes_human() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(1536), "1.5 KB");
    }
}
