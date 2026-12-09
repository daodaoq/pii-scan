//! 端到端 CLI 测试：真实拉起二进制，断言产物、退出码与报告字段。

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_pii-scan");

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmpdir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pii-scan-it-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("二进制应可执行")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).to_string()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).to_string()
}

const SAMPLE: &str = "name,id_card,phone,card,email\r\n\
alice,11010519491231002X,13812345678,4111111111111111,alice@corp.com\r\n\
bob,11010519491231002X,13900001111,4111111111111111,bob@corp.com\r\n";

#[test]
fn masks_file_in_place_dir_and_keeps_source() {
    let dir = tmpdir("basic");
    let src = dir.join("customers.csv");
    std::fs::write(&src, SAMPLE).unwrap();
    let before = std::fs::read(&src).unwrap();

    let out = run(&["scan", src.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let masked = dir.join("customers.masked.csv");
    assert!(masked.exists(), "应在同目录生成 customers.masked.csv");

    let text = std::fs::read_to_string(&masked).unwrap();
    assert!(text.contains("110105********002X"), "身份证未脱敏: {text}");
    assert!(text.contains("138****5678"), "手机号未脱敏: {text}");
    assert!(text.contains("411111******1111"), "银行卡未脱敏: {text}");
    assert!(text.contains("a****@corp.com"), "邮箱未脱敏: {text}");
    assert!(!text.contains("11010519491231002X"), "不应保留明文身份证");
    assert!(!text.contains("13812345678"), "不应保留明文手机号");

    // 结构不变：换行符仍是 CRLF，行数列数一致
    assert!(text.contains("\r\n"));
    assert_eq!(text.lines().count(), SAMPLE.lines().count());

    // 源文件字节级不变
    assert_eq!(before, std::fs::read(&src).unwrap(), "源文件必须保持不变");

    assert!(stdout(&out).contains("输出："));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn writes_json_report_without_plaintext() {
    let dir = tmpdir("report");
    let src = dir.join("customers.csv");
    std::fs::write(&src, SAMPLE).unwrap();
    let report = dir.join("r.json");

    let out = run(&[
        "scan",
        src.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let raw = std::fs::read_to_string(&report).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();

    assert_eq!(v["tool"]["name"], "pii-scan");
    assert_eq!(v["summary"]["idCard"], 2);
    assert_eq!(v["summary"]["phone"], 2);
    assert_eq!(v["summary"]["bankCard"], 2);
    assert_eq!(v["summary"]["email"], 2);
    assert_eq!(v["scan"]["filesScanned"], 1);
    assert_eq!(v["scan"]["filesSkipped"], 0);
    assert!(v["scan"]["bytesScanned"].as_u64().unwrap() > 0);
    assert!(v["scan"]["startedAt"].as_str().unwrap().contains('T'));

    let first = &v["findings"][0];
    assert_eq!(first["file"], "customers.csv");
    assert_eq!(first["line"], 2);
    assert!(first["masked"].as_str().unwrap().contains('*'));

    // 报告本身不得出现明文
    assert!(!raw.contains("11010519491231002X"), "报告泄露了身份证明文");
    assert!(!raw.contains("13812345678"), "报告泄露了手机号明文");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn refuses_overwrite_without_force() {
    let dir = tmpdir("force");
    let src = dir.join("a.csv");
    std::fs::write(&src, SAMPLE).unwrap();
    let masked = dir.join("a.masked.csv");
    std::fs::write(&masked, "SENTINEL").unwrap();

    let out = run(&["scan", src.to_str().unwrap()]);
    assert!(!out.status.success(), "默认应拒绝覆盖");
    assert!(stderr(&out).contains("--force"), "提示应包含 --force");
    assert_eq!(
        std::fs::read_to_string(&masked).unwrap(),
        "SENTINEL",
        "拒绝覆盖时不得改动已有文件"
    );

    let forced = run(&["scan", src.to_str().unwrap(), "--force"]);
    assert!(forced.status.success(), "stderr: {}", stderr(&forced));
    assert!(std::fs::read_to_string(&masked).unwrap().contains("****"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn no_mask_and_dry_run_write_nothing() {
    let dir = tmpdir("nomask");
    let src = dir.join("a.csv");
    std::fs::write(&src, SAMPLE).unwrap();
    let report = dir.join("r.json");

    let out = run(&[
        "scan",
        src.to_str().unwrap(),
        "--no-mask",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(!dir.join("a.masked.csv").exists(), "--no-mask 不应生成副本");
    assert!(report.exists(), "--no-mask 仍应输出报告");

    std::fs::remove_file(&report).unwrap();
    let dry = run(&[
        "scan",
        src.to_str().unwrap(),
        "--dry-run",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(dry.status.success(), "stderr: {}", stderr(&dry));
    assert!(!report.exists(), "--dry-run 不应写任何文件");
    assert!(!dir.join("a.masked.csv").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fail_on_findings_exit_code() {
    let dir = tmpdir("failflag");
    let src = dir.join("a.csv");
    std::fs::write(&src, SAMPLE).unwrap();

    let out = run(&[
        "scan",
        src.to_str().unwrap(),
        "--fail-on-findings",
        "--dry-run",
    ]);
    assert_eq!(out.status.code(), Some(1), "有命中时退出码应为 1");

    let clean = dir.join("clean.txt");
    std::fs::write(&clean, "hello world\nnothing here\n").unwrap();
    let ok = run(&[
        "scan",
        clean.to_str().unwrap(),
        "--fail-on-findings",
        "--dry-run",
    ]);
    assert_eq!(ok.status.code(), Some(0), "无命中时退出码应为 0");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn directory_mode_mirrors_structure() {
    let dir = tmpdir("dirmode");
    let root = dir.join("demo");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(root.join("target")).unwrap();
    std::fs::write(root.join("a.csv"), SAMPLE).unwrap();
    std::fs::write(root.join("sub/b.log"), "tel=13812345678\n").unwrap();
    std::fs::write(root.join("target/skip.csv"), SAMPLE).unwrap();

    let out = run(&["scan", root.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    let out_dir = entries
        .iter()
        .find(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().starts_with("demo.masked."))
                .unwrap_or(false)
        })
        .expect("应生成 demo.masked.<时间戳> 目录")
        .clone();

    assert!(out_dir.join("a.csv").exists(), "应保持顶层结构");
    assert!(out_dir.join("sub/b.log").exists(), "应保持子目录结构");
    assert!(!out_dir.join("target").exists(), "默认应跳过 target 目录");

    let log = std::fs::read_to_string(out_dir.join("sub/b.log")).unwrap();
    assert!(log.contains("138****5678"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn clean_file_is_copied_byte_identical() {
    let dir = tmpdir("clean");
    let src = dir.join("plain.txt");
    let body = "no pii here\njust text\n";
    std::fs::write(&src, body).unwrap();

    let out = run(&["scan", src.to_str().unwrap()]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let masked = dir.join("plain.masked.txt");
    assert_eq!(std::fs::read_to_string(&masked).unwrap(), body);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verbose_lists_each_file() {
    let dir = tmpdir("verbose");
    let root = dir.join("d");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.txt"), "13812345678\n").unwrap();
    std::fs::write(root.join("b.txt"), "13900001111\n").unwrap();

    let out = run(&["scan", root.to_str().unwrap(), "-v", "--no-mask"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let s = stdout(&out);
    assert!(s.contains("各文件命中数"), "verbose 应逐文件列出: {s}");
    assert!(s.contains("a.txt") && s.contains("b.txt"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn custom_suffix_and_missing_path() {
    let dir = tmpdir("suffix");
    let src = dir.join("a.csv");
    std::fs::write(&src, SAMPLE).unwrap();

    let out = run(&["scan", src.to_str().unwrap(), "--suffix", ".safe"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(dir.join("a.safe.csv").exists());

    let missing = run(&["scan", dir.join("nope.csv").to_str().unwrap()]);
    assert_eq!(missing.status.code(), Some(2), "路径不存在应返回 2");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn binary_file_is_skipped() {
    let dir = tmpdir("binary");
    let src = dir.join("blob.bin");
    std::fs::write(&src, [0u8, 1, 2, 3, 0, 255, 254]).unwrap();

    let out = run(&[
        "scan",
        src.to_str().unwrap(),
        "--report",
        dir.join("r.json").to_str().unwrap(),
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("r.json")).unwrap()).unwrap();
    assert_eq!(v["scan"]["filesSkipped"], 1);
    assert_eq!(v["skipped"][0]["reason"], "binary");
    assert!(!dir.join("blob.masked.bin").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn help_and_version_work() {
    let h = run(&["--help"]);
    assert!(h.status.success());
    assert!(stdout(&h).contains("pii-scan"));

    let v = run(&["--version"]);
    assert!(v.status.success());
    assert!(stdout(&v).contains("0.1.0"));
}
