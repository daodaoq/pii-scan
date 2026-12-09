//! 大数据集生成器：为「感受 Rust 性能」准备百万级数据。
//!
//! 用法（务必用 release，debug 会慢 10~30 倍）：
//! ```bash
//! cargo run --release --example gen_data -- --rows 1000000 --out data/big-1m.csv
//! cargo run --release --example gen_data -- --rows 2000000 --out data/big-2m.log --format log
//! ```
//!
//! 生成的数据里约 1% 的行含敏感信息（真实场景通常更低），其余是无关内容，
//! 这样既能压出真实吞吐，也能验证命中路径没有退化成 O(n²)。

use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::Instant;

const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const CHECK: [u8; 11] = *b"10X98765432";

/// 给 17 位前缀补上 GB 11643 校验位
fn id_with_check(prefix17: &str) -> String {
    let b = prefix17.as_bytes();
    let mut sum = 0u32;
    for (i, w) in WEIGHTS.iter().enumerate() {
        sum += u32::from(b[i] - b'0') * w;
    }
    let mut s = String::with_capacity(18);
    s.push_str(prefix17);
    s.push(CHECK[(sum % 11) as usize] as char);
    s
}

/// 给前缀补上 Luhn 校验位
fn luhn_complete(prefix: &str) -> String {
    let mut sum = 0u32;
    for (i, ch) in prefix.bytes().rev().enumerate() {
        let mut d = u32::from(ch - b'0');
        if i % 2 == 0 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    let check = (10 - sum % 10) % 10;
    let mut s = String::with_capacity(prefix.len() + 1);
    s.push_str(prefix);
    s.push((b'0' + check as u8) as char);
    s
}

struct Args {
    rows: usize,
    out: String,
    format: String,
}

fn parse_args() -> Args {
    let mut rows = 1_000_000usize;
    let mut out = "data/big.csv".to_string();
    let mut format = "csv".to_string();

    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--rows" => rows = it.next().and_then(|v| v.parse().ok()).unwrap_or(rows),
            "--out" => out = it.next().unwrap_or(out),
            "--format" => format = it.next().unwrap_or(format),
            "--help" | "-h" => {
                println!("用法: gen_data [--rows N] [--out PATH] [--format csv|log]");
                std::process::exit(0);
            }
            other => eprintln!("忽略未知参数: {other}"),
        }
    }
    Args { rows, out, format }
}

fn main() -> std::io::Result<()> {
    let args = parse_args();
    if let Some(parent) = std::path::Path::new(&args.out).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    // 固定种子的线性同余，保证每次生成的数据一致（便于对比不同版本性能）
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };

    let file = File::create(&args.out)?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    let started = Instant::now();

    if args.format == "log" {
        for i in 0..args.rows {
            if i % 100 == 0 {
                let id = id_with_check(&format!("11010519900307{:03}", i % 1000));
                let card = luhn_complete("622202020011223344");
                writeln!(
                    w,
                    "2026-12-09T10:00:00Z INFO user=u{i}@corp.com id={id} card={card} ip=10.0.{}.{}",
                    next() % 255,
                    next() % 255
                )?;
            } else {
                writeln!(
                    w,
                    "2026-12-09T10:00:00Z DEBUG handler=order.create rid={i:012} elapsed={}ms msg=\"ok\" payload={}",
                    next() % 9 + 1,
                    "x".repeat(40)
                )?;
            }
        }
    } else {
        writeln!(w, "id,name,id_card,phone,bank_card,email,note")?;
        for i in 0..args.rows {
            if i % 100 == 0 {
                let id = id_with_check(&format!("11010519900307{:03}", i % 1000));
                let phone = format!("138{:08}", i % 100_000_000);
                let card = luhn_complete(&format!("622202{:010}", i % 10_000_000_000));
                writeln!(
                    w,
                    "{i},user{i},{id},{phone},{card},user{i}@corp.com,含敏感信息"
                )?;
            } else {
                writeln!(
                    w,
                    "{i},user{i},,,,user{i}@corp.com,普通记录 rid={:012} amount={}.{:02}",
                    u64::from(next()) % 1_000_000_000_000,
                    next() % 10_000,
                    next() % 100
                )?;
            }
        }
    }

    w.flush()?;
    drop(w);

    let size = std::fs::metadata(&args.out)?.len();
    let elapsed = started.elapsed().as_secs_f64();
    println!(
        "已生成 {}：{} 行 / {:.1} MB / {:.2}s（{:.0} MB/s）",
        args.out,
        args.rows,
        size as f64 / 1024.0 / 1024.0,
        elapsed,
        size as f64 / 1024.0 / 1024.0 / elapsed
    );
    Ok(())
}
