# Rust 敏感数据扫描器（pii-scan）技术方案

> 版本：v0.1（计划稿）
> 目标读者：具备 Java 背景、刚入门 Rust 的开发者
> 定位：第一个 Rust 实战项目，可量化地体现「内存安全 + 零成本抽象 + 无数据竞争并行」

---

## 1. 目标与验收标准

### 1.1 一句话目标

命令行指定**一个待识别的文件**（也兼容传目录），识别其中的敏感数据（身份证、手机号、银行卡、邮箱），
**在该文件的同级目录直接生成一个「识别 + 脱敏」后的新文件**，原文件保持不动；另可选输出一份 JSON 识别报告用于审计。

### 1.2 验收标准（可量化，不达标就不算完成）

| 指标 | 目标值 | 测量方式 |
| --- | --- | --- |
| 吞吐（文本、命中率 < 1%） | ≥ 200 MB/s | `criterion` + 1 GB 合成数据 |
| 峰值内存 | 与文件大小无关，恒 < 200 MB | `/usr/bin/time -v` 或 Windows 任务管理器 |
| 单文件 | 支持 10 GB 单文件不 OOM | 生成 10 GB 日志实测 |
| 正确性 | 身份证校验位、银行卡 Luhn 100% 正确 | 单元测试 + 正负样本集 |
| 健壮性 | 畸形/乱码/二进制输入不 panic | `cargo fuzz` 跑 10 分钟无 crash |
| 安全 | 业务代码 `#![forbid(unsafe_code)]` | 编译期强制 |
| 脱敏 | 输出文件结构不变、可被原程序解析 | 脱敏后 CSV/JSON 能正常打开 |
| 输出位置 | 与原文件**同目录**、文件名可预测 | `dir/a.csv` → `dir/a.masked.csv` |
| 源文件安全 | 原文件字节级不变 | 扫描前后 `sha256sum` 一致 |

### 1.3 明确不做（MVP 边界）

- 不做中文姓名、地址识别（需要 NER/模型，另立项目）；
- 不做数据库直连扫描（先做文件，后续再接 JDBC/MySQL 协议）；
- 不做 Web 界面、不做服务化、不写 async；
- 不做增量扫描、不做守护进程。

---

## 2. 为什么这个项目能体现 Rust

| Rust 特性 | 在项目里的落点 |
| --- | --- |
| 所有权 / 借用 | 流式处理时每行数据只有一个所有者，零拷贝传引用，编译器阻止 use-after-free |
| 无 GC | 处理 10 GB 文件时没有 GC 停顿，延迟曲线平稳 |
| 零成本抽象 | 迭代器链 `filter/map` 编译后与手写循环等价 |
| 无数据竞争的并行 | `rayon` 并行处理文件，`Send/Sync` 由编译器检查，不需要锁也不会错 |
| 默认内存安全 | `regex` crate 线性时间匹配，天然免疫 ReDoS；Java `Pattern` 做不到 |
| 错误处理 | `Result` + `?` 强制处理每条 IO 错误，不会像 Java 那样悄悄吞异常 |

---

## 3. 技术选型（全部为主流 crate）

原则：**只用社区最主流、文档最全的库，不引入 async、不引入 ORM、不引入框架**。

### 3.1 运行时依赖

| crate | 版本 | 用途 | 选它的理由 |
| --- | --- | --- | --- |
| `clap` | 4.x（`derive` 特性） | CLI 参数解析 | Rust CLI 事实标准，派生宏写法最省事 |
| `walkdir` | 2.x | 目录遍历 | 简单直接，可控制是否跟随符号链接 |
| `ignore` | 0.4.x | 按 `.gitignore` 跳过文件 | 与 ripgrep 同源，避免扫 `target/`、`node_modules/` |
| `regex` | 1.x | 规则匹配 | 线性时间，无回溯爆炸 |
| `aho-corasick` | 1.x | 多关键词预过滤 | 先用字面量快速筛，只有命中才跑正则，提速数倍 |
| `memchr` | 2.x | 字节级快速查找 | SIMD 加速，处理大文件的关键 |
| `rayon` | 1.x | 数据并行 | 「把 `iter()` 换成 `par_iter()`」即可并行，学习成本最低 |
| `crossbeam-channel` | 0.5.x | 有界通道（可选） | 需要背压时用；纯 rayon 方案可以不要 |
| `serde` + `serde_json` | 1.x | 报告与配置序列化 | 标配 |
| `csv` | 1.3.x | CSV 读写（脱敏用） | 正确处理引号、转义、换行 |
| `encoding_rs` | 0.8.x | GBK/GB18030 解码 | 国内项目大量 GBK 文件，必须处理 |
| `anyhow` | 1.x | 应用层错误汇总 | 边界处统一错误类型 |
| `thiserror` | 2.x | 库层错误定义 | 让调用方可以 match 具体错误 |
| `tracing` + `tracing-subscriber` | 0.1 / 0.3 | 结构化日志 | 比 `println!` 可控，支持 `RUST_LOG=debug` |
| `indicatif` | 0.17.x | 进度条 | 仅在 TTY 下启用，重定向时自动静默 |
| `jiff` 或 `time` | 最新 | 时间戳与日期校验 | 身份证要校验出生日期合法性 |
| `hmac` + `sha2` | 0.12 / 0.10 | 伪名化（HMAC-SHA256） | 脱敏后仍能按同一值关联，且不可逆 |
| `tempfile` | 3.x | 原子写文件 | 先写临时文件再 rename，避免半截输出 |

### 3.2 开发期依赖

| crate | 用途 |
| --- | --- |
| `criterion` | 基准测试，出吞吐报告 |
| `assert_cmd` + `predicates` | 端到端 CLI 测试 |
| `tempfile` | 测试用临时目录 |
| `proptest` | 属性测试（生成的输入不 panic） |
| `cargo-fuzz` | 模糊测试（单独工具，跑在 `fuzz/` 目录） |

### 3.3 明确不用的东西（重要）

- **不用 `tokio` / async**：这是 CPU 密集的批处理，线程池（rayon）比 async 简单且更快，初学阶段引入 async 只会增加心智负担；
- 不用 `memmap2`：mmap 在「文件被截断」时会产生 SIGBUS（进程直接挂），第一版用 `BufReader` 分块读，安全且足够快；
- 不用 `unsafe`：全部用安全代码，性能已经够；等基准数据出来后，再考虑在热点（如 `memchr` 已内部优化）之外是否需要 `unsafe`。

---

## 4. 架构设计

### 4.1 分层

```
src/
├── main.rs            // 只做：解析参数 → 调 run() → 映射退出码
├── cli.rs             // clap 结构体与子命令定义
├── error.rs           // thiserror 定义 ScanError；对外统一 anyhow
├── config.rs          // 规则集加载（内置默认 + 可选 YAML 覆盖）
├── walk.rs            // 目录遍历、文件过滤（扩展名/大小/二进制判定）
├── read.rs            // 编码探测 + 分块读取 + 行切分
├── detect/
│   ├── mod.rs         // Detector trait 与注册表
│   ├── id_card.rs     // 身份证（含校验位）
│   ├── phone.rs       // 手机号（含上下文判定）
│   ├── bank_card.rs   // 银行卡（含 Luhn）
│   └── email.rs       // 邮箱
├── report.rs          // 报告聚合与写出（JSON / Markdown）
├── mask.rs            // 脱敏：策略 + 各类文件的改写
└── progress.rs        // 进度与统计
```

### 4.2 核心 trait（扩展点）

```rust
/// 一个检测器：给定一行文本与上下文，返回所有命中。
pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;
    /// 快速预过滤：绝大多数行在这里就被排除，避免跑正则。
    fn prefilter(&self, line: &[u8]) -> bool;
    /// 精确匹配 + 校验（校验位/日期/Luhn/上下文）。
    fn detect(&self, line: &str, offset: usize) -> Vec<Match>;
}

pub struct Match {
    pub kind: Kind,          // IdCard / Phone / BankCard / Email
    pub start: usize,        // 字节偏移
    pub end: usize,
    pub confidence: Confidence, // High / Medium
    pub sample: String,      // 报告中只保留脱敏后的片段
}
```

新增一种规则 = 加一个文件 + 注册一行，不改主流程。这是给后续「接你们产品的规则引擎」留的接口。

### 4.3 数据流（关键：内存恒定）

```
walkdir 遍历
   │  (逐文件，不收集到 Vec)
   ▼
按扩展名/大小/魔数过滤 ──► 跳过二进制、超大文件（记录跳过原因）
   ▼
BufReader 8 KiB 分块 ──► 解码（UTF-8 失败则 GB18030）──► 逐行
   ▼
aho-corasick 预过滤 ──► 命中才跑各 Detector
   ▼
结果行 → 汇总器（rayon reduce / Mutex<Report> 只做累加）
   ▼
报告写出（临时文件 + rename）
```

**并行模型**：文件级并行（`par_iter`），每个文件内部串行。原因：文件数通常远大于核数，
而单文件内并行会破坏「内存恒定」；这样既简单又能吃满多核。

### 4.4 内存控制手段

1. 任何地方不 `read_to_string()` 整个文件；
2. 报告只保留「路径 + 行号 + 类型 + 脱敏片段 + 置信度」，不保留原文；
3. 命中结果分片聚合，超过 N 条（默认 10 万）后按文件截断并标记 `truncated`；
4. 单文件超过阈值（默认 50 MB）跳过并记录，可用 `--max-file-size` 调整。

---

## 5. 检测规则设计

### 5.1 四类规则

| 类型 | 预过滤 | 精确规则 | 置信度 |
| --- | --- | --- | --- |
| 身份证 | 含 18 位连续数字/X | `[1-9]\d{5}(19\|20)\d{2}(0[1-9]\|1[0-2])(0[1-9]\|[12]\d\|3[01])\d{3}[\dXx]` + **GB 11643 校验位** + 出生日期合法 | High（校验通过）/ Medium（校验失败） |
| 手机号 | 含 `1` 且长度够 | `1[3-9]\d{9}`，边界用非数字卡住；可选上下文词（手机/电话/tel/mobile/联系方式）提升置信度 | Medium（有上下文）/ Low |
| 银行卡 | 含 13–19 位数字串 | `\d{13,19}` + **Luhn 校验** + 排除全同数字/顺序数字 | High（Luhn 通过） |
| 邮箱 | 含 `@` | 常规邮箱正则 + 域名至少一个点 + TLD 长度 2–24 | High |

### 5.2 降低误报的三个手段

1. **校验位优先**：身份证和银行卡都做数学校验，能砍掉绝大部分误报；
2. **边界约束**：正则两侧加 `(?<!\d)` / `(?!\d)`，避免从长数字串中间截取；
3. **上下文加权**：字段名/键名（如 CSV 表头、JSON key）命中 `phone`、`id_card`、`身份证` 时提升置信度。

### 5.3 规则可配置

内置默认规则写死在代码里（保证开箱可用），同时支持 `--rules rules.yaml` 覆盖：
关键词、正则、校验器名、置信度、脱敏策略。**第一版只实现「加载 + 合并」，不做热更新。**

---

## 6. 输出设计

### 6.1 输出位置与命名（按你的要求）

**主产物是「识别后的文件」**：输入一个文件，就在**该文件所在的同一目录**生成一个脱敏后的新文件。

```
输入：E:\work\data\customers.csv
输出：E:\work\data\customers.masked.csv          ← 默认产物（同目录、同格式）
报告：E:\work\data\customers.pii-report.20261209-161500.json   ← 可选（--report）
```

命名规则：

- 默认在扩展名前插入 `.masked`：`a.csv` → `a.masked.csv`，`app.log` → `app.masked.log`；
- 用 `--suffix` 自定义后缀（如 `--suffix .safe` → `a.safe.csv`）；
- 输出文件已存在时**默认拒绝**，需显式加 `--force` 才覆盖（防止覆盖上一次的结果）；
- 无扩展名的文件（如 `config`）输出为 `config.masked`。

兼容目录输入（可选能力，不是主路径）：

```
E:\work\demo-app\                      → E://work//demo-app.masked.20261209-161500\   （保持相对路径结构）
```

两种模式都遵守：**源文件/源目录只读，绝不原地修改**；输出先写临时文件再原子 `rename`，中断不会留下半个文件。

### 6.2 报告结构（JSON）

```json
{
  "tool": { "name": "pii-scan", "version": "0.1.0" },
  "scan": {
    "root": "E:\\work\\demo-app",
    "startedAt": "2026-12-09T16:15:00+08:00",
    "durationMs": 1842,
    "filesScanned": 312,
    "filesSkipped": 27,
    "bytesScanned": 48392011
  },
  "summary": { "idCard": 12, "phone": 340, "bankCard": 5, "email": 88, "truncated": false },
  "findings": [
    {
      "file": "src/main/resources/sample.csv",
      "line": 42,
      "kind": "idCard",
      "confidence": "High",
      "masked": "110101********1234"
    }
  ],
  "skipped": [
    { "file": "target/app.jar", "reason": "binary" },
    { "file": "data/huge.log", "reason": "tooLarge" }
  ]
}
```

**报告里永远不放明文**，只放脱敏片段——报告本身也是敏感文件，这一条必须遵守。

### 6.3 控制台输出

- 默认：一行摘要 + 命中 Top 5 文件；
- `-v`：列出每个文件的命中数；
- 进度条只在终端（TTY）显示，被重定向到文件时自动关闭，避免污染日志。

---

## 7. 脱敏设计

### 7.1 策略

| 策略 | 示例 | 适用 |
| --- | --- | --- |
| 部分保留（默认） | `110101199001011234` → `110101********1234` | 身份证、银行卡 |
| 中段掩码 | `13812345678` → `138****5678` | 手机号 |
| 局部掩码 | `alice@corp.com` → `a***@corp.com` | 邮箱 |
| HMAC 伪名化（可选） | `13812345678` → `pii_7f3a9c21` | 需要保持「同一个值映射到同一个结果」时（跨文件关联分析） |

HMAC 密钥来自 `--hmac-key-file`（不写在命令行，避免进 shell 历史），同一个密钥下映射稳定，换密钥则全部变化。

### 7.2 按文件类型处理

| 类型 | 处理方式 |
| --- | --- |
| `.csv` / `.tsv` | 用 `csv` crate 逐行逐列解析，只处理命中列，保留引号与换行语义 |
| `.json` / `.jsonl` | `serde_json` 流式解析；`.jsonl` 逐行处理，大 JSON 用 `Deserializer::from_reader` 逐个 value 处理 |
| `.txt` / `.log` / `.md` / `.sql` / 源码 | 按行处理，正则替换（替换时用字节偏移，避免二次扫描） |
| 其他二进制 | 跳过，报告中记录 |

### 7.3 必须处理的边界

1. **编码**：先按 UTF-8 解码，失败再试 GB18030，仍失败则跳过并记录 `encoding`；脱敏输出**保持原编码**。
2. **换行符**：CRLF 文件必须仍输出 CRLF（逐行读写时保留 `\r`）。
3. **幂等性**：对已脱敏文件再跑一次，命中数应为 0（可用测试断言）。
4. **大小不变**：部分掩码会改变长度（`138****5678` 与原文等长；`110101********1234` 也等长），
   本方案统一采用**等长替换**，避免破坏依赖列宽的文件格式。
5. **权限**：脱敏副本默认继承源文件权限，不额外放宽。

---

## 8. CLI 设计

```text
pii-scan scan <PATH> [OPTIONS]

必填：
  <PATH>                      待识别的文件路径（也支持传目录，走目录模式）

主产物：
  --suffix <SUFFIX>           输出文件后缀，默认 .masked  → a.csv / a.masked.csv
  --force                     输出文件已存在时允许覆盖（默认拒绝）
  --no-mask                   只识别、不生成脱敏文件（配合 --report 做纯检测）
  --mask-strategy <partial|hmac>   默认 partial；hmac 需要 --hmac-key-file
  --hmac-key-file <FILE>      hmac 策略的密钥文件（不写在命令行）

报告（可选）：
  --report <FILE>             额外输出 JSON 报告；默认不生成
  --format <json|md>          报告格式，默认 json

扫描控制：
  --include <GLOB>            目录模式下只扫描匹配文件，可重复
  --exclude <GLOB>            排除文件/目录，可重复（默认已排除 target/.git/node_modules）
  --max-file-size <SIZE>      单文件上限，默认 50MB（支持 10MB/1GB 写法）
  --threads <N>               目录模式的并行线程数，默认 = CPU 核数
  --min-confidence <high|medium|low>  只处理不低于该置信度的命中
  --rules <FILE>              自定义规则 YAML

其他：
  -v, --verbose               详细输出
  -q, --quiet                 只输出摘要
  --fail-on-findings          有命中时退出码为 1（给 CI 用）
  --dry-run                   只统计，不写任何文件
```

**退出码约定**：`0` 正常；`1` 有命中且指定了 `--fail-on-findings`；`2` 参数错误；`3` 部分文件读取失败（其余成功）。

---

## 9. 安全与健壮性设计

| 风险 | 对策 |
| --- | --- |
| 路径穿越 / 软链循环 | 默认不跟随符号链接（`walkdir` 关 `follow_links`），`--follow-links` 时用 `canonicalize` + 记录已访问 inode |
| 符号链接指向系统文件 | 默认跳过；显式开启时只允许根目录子树内 |
| 正则 ReDoS | 用 `regex` crate（线性时间），不用 `fancy-regex` |
| 内存耗尽 | 分块读 + 报告截断 + 单文件大小上限 |
| 输出覆盖用户文件 | 报告/副本默认新建文件名带时间戳；目标已存在则拒绝覆盖（除非 `--force`） |
| 日志泄露敏感值 | 日志只打文件路径与计数，绝不打命中内容 |
| panic 导致半截输出 | 临时文件 + `rename`；`main` 里 `catch_unwind` 兜底并返回退出码 3 |
| 恶意构造的畸形输入 | `proptest` + `cargo-fuzz` 覆盖「分行/解码/规则匹配」三个入口 |

---

## 10. 测试与验证计划

| 层级 | 内容 | 工具 |
| --- | --- | --- |
| 单元测试 | 每类检测器的正样本、负样本、边界（15 位老身份证、全 0 卡号、带空格手机号） | `#[test]` |
| 属性测试 | 「任意 UTF-8 输入都不 panic」「脱敏后再次扫描命中为 0」 | `proptest` |
| 集成测试 | 造一个临时目录跑完整 CLI，断言报告字段与退出码 | `assert_cmd` + `tempfile` |
| 模糊测试 | 对分行器与解码器喂随机字节 | `cargo fuzz` |
| 基准测试 | 1 GB 合成数据，测吞吐与内存 | `criterion` + `time -v` |
| 对照测试 | 同一批数据用现有 Java 实现跑一遍，比较吞吐/内存 | JMH |

**测试数据**：写一个 `xtask` 子命令或独立脚本生成 1 GB 合成日志（含 0.5% 命中率），
避免把大文件提交进仓库。

---

## 12. 风险与取舍

| 风险 | 影响 | 处理 |
| --- | --- | --- |
| 手机号误报高（订单号、时间戳） | 报告噪音大 | 默认只报 `Medium` 及以上；上下文加权；提供 `--min-confidence` |
| 中文姓名/地址识别缺失 | 覆盖不全 | MVP 明确不做，后续接模型或词典 |
| GBK 与 UTF-8 混杂 | 乱码导致漏检 | 按文件探测编码，失败则跳过并统计 |
| 大文件拖慢整体 | 尾部长尾 | 文件级并行 + 大文件单独计数；必要时先按大小排序调度 |
| 初学者过早优化 | 卡在细节 | 先用最直白的实现跑通，M5 再用 `criterion` 定位热点 |
| 规则误伤（把正常文本改成掩码） | 脱敏副本不可用 | 只对「通过校验」的命中脱敏；提供 `--dry-run` 预览 |

---

## 13. 目录结构与依赖清单

```
pii-scan/
├── Cargo.toml
├── README.md
├── src/
│   ├── main.rs
│   ├── cli.rs
│   ├── error.rs
│   ├── config.rs
│   ├── walk.rs
│   ├── read.rs
│   ├── detect/{mod.rs,id_card.rs,phone.rs,bank_card.rs,email.rs}
│   ├── report.rs
│   ├── mask.rs
│   └── progress.rs
├── tests/
│   ├── cli_scan.rs
│   └── mask_roundtrip.rs
├── benches/
│   └── throughput.rs
├── fuzz/
│   └── fuzz_targets/split_lines.rs
└── rules/
    └── default.yaml
```

`Cargo.toml` 关键片段（版本用 `cargo add` 拉最新稳定版即可）：

```toml
[package]
name = "pii-scan"
version = "0.1.0"
edition = "2024"

[dependencies]
clap = { version = "4", features = ["derive"] }
walkdir = "2"
ignore = "0.4"
regex = "1"
aho-corasick = "1"
memchr = "2"
rayon = "1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
csv = "1.3"
encoding_rs = "0.8"
anyhow = "1"
thiserror = "2"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
indicatif = "0.17"
hmac = "0.12"
sha2 = "0.10"
tempfile = "3"

[dev-dependencies]
criterion = "0.5"
assert_cmd = "2"
predicates = "3"
proptest = "1"

[[bench]]
name = "throughput"
harness = false
```

---

## 14. 最终交付清单

- [ ] `cargo run -- scan <文件>` 在同目录生成 `<原名>.masked.<扩展名>`，源文件不变
- [ ] `cargo run -- scan <文件> --report r.json` 额外输出识别报告
- [ ] 目录模式：`cargo run -- scan <目录>` 生成 `<目录名>.masked.<时间戳>\`
- [ ] 四类规则 + 两类校验（GB 11643、Luhn）
- [ ] 吞吐 ≥ 200 MB/s，峰值内存 < 200 MB（10 GB 文件）
- [ ] `cargo clippy -- -D warnings` 通过
- [ ] `cargo fuzz` 10 分钟无 crash
- [ ] 单元 + 集成测试覆盖率 > 70%
- [ ] README：用法、指标、与 Java 版的对比数据
- [ ] 一份 1 页的「Rust 安全与性能实测」说明，可用于内部分享