//! 用 `samples/` 下的示例数据集做「验收式」测试 —— 每条断言对应 README 里的一句预期。
//!
//! 读法建议：
//!   1. `samples/customers.csv` 是主样本，10 行数据里刻意混了合法/非法/半合法的情况；
//!   2. 每个 `#[test]` 只验证一件事，失败时会直接告诉你哪条规则不对；
//!   3. 断言里的数字（31 / 8 / 7 / 8 / 8）来自 README 的「预期结果」表。
//!
//! 跑：`cargo test --test samples_test -- --nocapture`

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_pii-scan");
static SEQ: AtomicU64 = AtomicU64::new(0);

/// 仓库里的 samples 目录（编译期就确定，不依赖运行目录）。
fn samples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("samples")
}

/// 把样本复制到临时目录再跑，避免测试污染仓库里的样本文件。
fn stage(sample: &str) -> (PathBuf, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pii-scan-samples-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let src = dir.join(sample);
    std::fs::copy(samples_dir().join(sample), &src).unwrap();
    (dir, src)
}

/// 调 CLI，返回（标准输出, 报告 JSON）。
fn scan_with_report(src: &Path, report: &Path) -> (String, serde_json::Value) {
    let out = Command::new(BIN)
        .args([
            "scan",
            src.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
            "--force",
        ])
        .output()
        .expect("二进制应可执行");
    assert!(
        out.status.success(),
        "扫描失败：{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = serde_json::from_str(&std::fs::read_to_string(report).unwrap()).unwrap();
    (String::from_utf8_lossy(&out.stdout).to_string(), json)
}

#[test]
fn customers_csv_hits_all_four_kinds() {
    let (dir, src) = stage("customers.csv");
    let report = dir.join("r.json");
    let (stdout, v) = scan_with_report(&src, &report);

    // 10 行数据里：8 行有身份证、7 行有合法银行卡、8 行有手机号、8 行有邮箱。
    // 少的那几个正是「故意写错」的样本，用来证明不会无脑命中。
    assert_eq!(
        v["summary"]["idCard"], 8,
        "身份证应为 8（陈晨那条校验位错，降为 Medium 仍计入）"
    );
    assert_eq!(
        v["summary"]["bankCard"], 7,
        "银行卡应为 7（孙悦那条 Luhn 不过，应剔除）"
    );
    assert_eq!(
        v["summary"]["phone"], 8,
        "手机号应为 8（刘洋那条 128 号段非法，应剔除）"
    );
    assert_eq!(
        v["summary"]["email"], 8,
        "邮箱应为 8（孙悦那条缺 TLD，应剔除）"
    );
    assert_eq!(v["summary"]["truncated"], false);
    assert!(
        stdout.contains("命中 31 处"),
        "控制台摘要应为 31 处：{stdout}"
    );

    // 抽查脱敏结果：等长替换、结构与行数不变
    let masked = std::fs::read_to_string(dir.join("customers.masked.csv")).unwrap();
    assert!(masked.contains("110105********1239"), "身份证保留前 6 后 4");
    assert!(masked.contains("138****5678"), "手机号保留前 3 后 4");
    assert!(
        masked.contains("622202*********3446"),
        "银行卡保留前 6 后 4"
    );
    assert!(masked.contains("z*******@corp.com"), "邮箱只留首字母");
    assert_eq!(masked.lines().count(), 11, "含表头共 11 行，行数不变");

    // 明确「不该被改」的行
    assert!(masked.contains("12812345678"), "非法号段不应脱敏");
    assert!(
        masked.contains("4111111111111112"),
        "Luhn 不过的卡号不应脱敏"
    );
    assert!(masked.contains("sunyue@corp"), "缺 TLD 的邮箱不应脱敏");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn orders_csv_does_not_treat_order_id_as_bank_card() {
    let (dir, src) = stage("orders.csv");
    let report = dir.join("r.json");
    let (_, v) = scan_with_report(&src, &report);

    // 订单号是 18 位纯数字，最容易误判成银行卡；样本刻意让它们 Luhn 不通过。
    assert_eq!(v["summary"]["idCard"], 0, "订单号不应被当身份证");
    assert_eq!(v["summary"]["bankCard"], 2, "只有 pay_card 两列是合法卡号");
    assert_eq!(v["summary"]["phone"], 3);
    assert_eq!(v["summary"]["email"], 3);

    let masked = std::fs::read_to_string(dir.join("orders.masked.csv")).unwrap();
    // 第一行订单号应原样保留
    let first_order = "202612090000000012";
    assert!(masked.contains(first_order), "18 位订单号必须原样保留");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn messy_log_and_known_limitation_on_grouped_card() {
    let (dir, src) = stage("messy.log");
    let report = dir.join("r.json");
    let (_, v) = scan_with_report(&src, &report);

    assert_eq!(v["summary"]["idCard"], 1);
    assert_eq!(v["summary"]["email"], 2);
    assert_eq!(v["summary"]["phone"], 1);
    // 只命中「连续 16 位」那张卡；日志里 `6222 0202 0011 2233 440` 这种空格分组
    // 第一版不识别（README「已知限制」有说明），所以这里是 1 而不是 2。
    assert_eq!(v["summary"]["bankCard"], 1, "空格分组的卡号属已知限制");

    let masked = std::fs::read_to_string(dir.join("messy.masked.log")).unwrap();
    assert!(masked.contains("622202*********3446"));
    assert!(
        masked.contains("6222 0202 0011 2233 440"),
        "空格分组卡号保持原样（已知漏检）"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn gbk_sample_keeps_encoding_and_crlf() {
    let (dir, src) = stage("gbk-customers.csv");
    let report = dir.join("r.json");
    let (_, v) = scan_with_report(&src, &report);
    assert_eq!(v["summary"]["phone"], 2);

    let bytes = std::fs::read(dir.join("gbk-customers.masked.csv")).unwrap();
    // GBK: "姓名" = D0 D5 C3 FB，必须原样保留（不能转成 UTF-8）
    assert_eq!(&bytes[..4], &[0xD0, 0xD5, 0xC3, 0xFB], "GBK 编码必须保持");
    assert!(bytes.windows(2).any(|w| w == b"\r\n"), "CRLF 必须保持");
    // 用 GBK 解码后应看到脱敏结果
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("138****5678"));
    assert_eq!(
        bytes.len(),
        std::fs::metadata(&src).unwrap().len() as usize,
        "等长"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn rescanning_masked_output_finds_nothing() {
    let (dir, src) = stage("customers.csv");
    let report = dir.join("r1.json");
    scan_with_report(&src, &report);

    let masked_file = dir.join("customers.masked.csv");
    assert!(masked_file.exists());

    // 对脱敏产物再扫一次：命中必须为 0（幂等性）
    let report2 = dir.join("r2.json");
    let out = Command::new(BIN)
        .args([
            "scan",
            masked_file.to_str().unwrap(),
            "--report",
            report2.to_str().unwrap(),
            "--no-mask",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report2).unwrap()).unwrap();
    assert_eq!(v["summary"]["idCard"], 0);
    assert_eq!(v["summary"]["bankCard"], 0);
    assert_eq!(v["summary"]["phone"], 0);
    assert_eq!(v["summary"]["email"], 0);

    std::fs::remove_dir_all(&dir).ok();
}
