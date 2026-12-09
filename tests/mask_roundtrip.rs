//! 脱敏往返测试：等长、编码/换行保持、幂等、畸形输入不 panic。

use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pii_scan::detect::DetectorSet;
use pii_scan::mask::Masker;
use pii_scan::read::{LineScanner, decode_line};

const BIN: &str = env!("CARGO_BIN_EXE_pii-scan");
static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pii-scan-rt-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn scan(args: &[&str]) {
    let out = Command::new(BIN).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "命令失败: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn masking_is_idempotent() {
    let dir = tmpdir("idem");
    let src = dir.join("a.txt");
    std::fs::write(
        &src,
        "身份证11010519491231002X 手机13812345678 卡4111111111111111 邮箱alice@corp.com\n",
    )
    .unwrap();

    scan(&["scan", src.to_str().unwrap()]);
    let first = dir.join("a.masked.txt");
    let first_body = std::fs::read_to_string(&first).unwrap();
    assert!(first_body.contains("****"), "应产生掩码: {first_body}");

    // 对脱敏产物再扫一次：命中必须为 0（用 --no-mask 只出报告，不产生新副本）
    let report = dir.join("r2.json");
    scan(&[
        "scan",
        first.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
        "--no-mask",
    ]);
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(v["summary"]["idCard"], 0);
    assert_eq!(v["summary"]["phone"], 0);
    assert_eq!(v["summary"]["bankCard"], 0);
    assert_eq!(v["summary"]["email"], 0);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn keeps_crlf_and_gbk_bytes() {
    let dir = tmpdir("gbk");
    let src = dir.join("gbk.txt");
    // GBK: "手机" = CA D6 BB FA，随后是半角冒号和号码，行尾 CRLF
    let mut body: Vec<u8> = vec![0xCA, 0xD6, 0xBB, 0xFA, b':'];
    body.extend_from_slice(b"13812345678");
    body.extend_from_slice(b"\r\n");
    body.extend_from_slice(b"plain line\r\n");
    std::fs::write(&src, &body).unwrap();

    scan(&["scan", src.to_str().unwrap()]);
    let out = std::fs::read(dir.join("gbk.masked.txt")).unwrap();

    assert_eq!(&out[..4], &[0xCA, 0xD6, 0xBB, 0xFA], "GBK 中文必须原样保留");
    assert!(out.windows(2).any(|w| w == b"\r\n"), "必须保留 CRLF");
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("138****5678"), "手机号应被脱敏: {text}");
    assert_eq!(out.len(), body.len(), "等长替换：输出长度必须与输入一致");
    assert!(out.ends_with(b"plain line\r\n"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn utf8_multibyte_not_broken() {
    let dir = tmpdir("utf8");
    let src = dir.join("u.txt");
    let body = "用户：张三，手机 13812345678，备注：🌟 emoji 也要留着\n";
    std::fs::write(&src, body).unwrap();

    scan(&["scan", src.to_str().unwrap()]);
    let masked = std::fs::read_to_string(dir.join("u.masked.txt")).unwrap();
    assert!(masked.starts_with("用户：张三，手机 138****5678"));
    assert!(masked.contains("🌟"), "多字节字符不得被切坏");
    assert_eq!(masked.chars().count(), body.chars().count(), "字符数应保持");
    std::fs::remove_dir_all(&dir).ok();
}

/// 用确定性伪随机序列造畸形输入，验证「分行 → 解码 → 检测 → 脱敏」全链路不 panic。
#[test]
fn malformed_bytes_never_panic() {
    let set = DetectorSet::builtin();
    let masker = Masker::partial();
    let mut state: u64 = 0x5DEE_CE66_D1CE_1234;

    for round in 0..500 {
        let len = (state % 400) as usize + 1;
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            bytes.push((state >> 33) as u8);
        }
        // 混入高概率命中的片段，保证真的走到脱敏分支
        if round % 3 == 0 {
            bytes.extend_from_slice(b" 13812345678 ");
            bytes.extend_from_slice(b"alice@corp.com");
            bytes.push(b'\n');
        }

        let mut scanner = LineScanner::new(&bytes[..]);
        let mut out = Vec::with_capacity(bytes.len() + 8);
        while let Some(line) = scanner.next_line().unwrap() {
            let decoded = decode_line(line.bytes);
            let text = decoded.text();
            let founds = set.detect(text);
            if !founds.is_empty() {
                masker.apply(text, &founds, &mut out);
                assert!(!out.is_empty());
            }
        }
    }
}

#[test]
fn lengths_are_preserved_for_all_kinds() {
    let set = DetectorSet::builtin();
    let masker = Masker::partial();
    let line =
        "id=11010519491231002X phone=13812345678 card=4111111111111111 mail=alice.wang@corp.com.cn";
    let founds = set.detect(line);
    assert_eq!(founds.len(), 4);
    let mut buf = Vec::new();
    masker.apply(line, &founds, &mut buf);
    assert_eq!(buf.len(), line.len(), "等长替换");
}
