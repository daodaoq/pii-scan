//! 吞吐基准：`cargo bench`（release 构建）。
//!
//! 刻意不依赖 criterion：只需要「处理了多少字节 / 用了多少时间」，
//! 手写计时足够，且不引入额外依赖树。

use std::time::Instant;

use pii_scan::detect::DetectorSet;

/// 生成合成日志行，命中率约 0.5%。
fn synth(target_bytes: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut i = 0usize;
    while total < target_bytes && out.len() < 50_000 {
        i += 1;
        let line = match i % 200 {
            0 => format!(
                "2026-12-09T16:15:00Z INFO user=alice@corp.com id=11010519491231002X ip=10.0.0.{} trace={i:08x}",
                i % 255
            ),
            1 => format!(
                "2026-12-09T16:15:01Z INFO tel=13812345678 order=ORD-{i:09} amount=12.34 status=paid"
            ),
            2 => format!(
                "{{\"ts\":\"2026-12-09T16:15:02Z\",\"card\":\"4111111111111111\",\"amount\":88.00,\"seq\":{i}}}"
            ),
            _ => format!(
                "2026-12-09T16:15:03Z DEBUG handler=order.create rid={i:012} elapsed=3ms msg=\"ok\" payload={}",
                "x".repeat(40)
            ),
        };
        total += line.len() + 1;
        out.push(line);
    }
    out
}

fn main() {
    let set = DetectorSet::builtin();
    let lines = synth(16 << 20);
    let bytes: usize = lines.iter().map(|l| l.len() + 1).sum();

    // 预热
    for round in 0..2 {
        let t = Instant::now();
        let mut hits = 0usize;
        for line in &lines {
            hits += set.detect(line).len();
        }
        let elapsed = t.elapsed().as_secs_f64();
        let mbps = bytes as f64 / 1024.0 / 1024.0 / elapsed;
        println!(
            "round {round}: {} 行 / {:.1} MB / {:.0} ms / {:.1} MB/s / 命中 {} 处",
            lines.len(),
            bytes as f64 / 1024.0 / 1024.0,
            elapsed * 1000.0,
            mbps,
            hits
        );
    }
}
