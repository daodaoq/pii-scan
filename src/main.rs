//! 二进制入口：只做「解析参数 → 调 execute → 映射退出码」。
//!
//! 退出码约定：0 正常 / 1 有命中且指定了 --fail-on-findings / 2 参数或路径错误 /
//! 3 部分文件读取失败（其余成功）或内部 panic。

#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use pii_scan::cli::{Cli, Command};
use pii_scan::engine;

fn main() -> ExitCode {
    // clap 在参数非法时自行以 2 退出
    let cli = Cli::parse();

    let (verbose, quiet) = match &cli.command {
        Command::Scan(a) => (a.verbose, a.quiet),
    };
    init_tracing(verbose, quiet);

    let outcome = std::panic::catch_unwind(|| match cli.command {
        Command::Scan(args) => engine::execute(&args),
    });

    match outcome {
        Ok(Ok(o)) => ExitCode::from(o.exit_code),
        Ok(Err(err)) => {
            // 参数/路径类问题 → 2；其余（IO、规则等）也走 2，避免与「命中」混淆
            eprintln!("错误：{err:#}");
            ExitCode::from(2)
        }
        Err(_) => {
            eprintln!("内部错误：扫描过程发生 panic，已中止（未写完的输出文件已丢弃）");
            ExitCode::from(3)
        }
    }
}

fn init_tracing(verbose: u8, quiet: bool) {
    let fallback = if quiet {
        "error"
    } else if verbose > 0 {
        "pii_scan=debug,warn"
    } else {
        "warn"
    };
    let filter = EnvFilter::try_from_env("RUST_LOG").unwrap_or_else(|_| EnvFilter::new(fallback));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}
