# pii-scan

一个用 Rust 写的**流式敏感数据扫描器**：命令行指定一个文件（或目录），识别其中的
身份证、手机号、银行卡、邮箱，并在**源文件同目录**生成一份等长的脱敏副本，源文件不动。

作为第一个 Rust 实战项目，它刻意覆盖了几个「Rust 才有优势」的点：流式零拷贝读取、
`#![forbid(unsafe_code)]`、`regex` 线性时间匹配、`rayon` 文件级并行、无 GC 的稳定延迟。

---

## 1. 快速开始

```bash
# 编译
cargo build --release

# 扫描单个文件：同目录生成 customers.masked.csv，源文件不变
cargo run --release -- scan samples/customers.csv

# 同时输出 JSON 识别报告（报告里只有脱敏片段，没有明文）
cargo run --release -- scan samples/customers.csv --report report.json

# 只看统计、不写任何文件（CI 里常用，配合 --fail-on-findings）
cargo run --release -- scan samples/customers.csv --dry-run --fail-on-findings

# 目录模式：生成 demo.masked.<时间戳>/，保持相对路径结构
cargo run --release -- scan samples/
```

示例数据在 [`samples/`](samples)，由 `scripts/gen_samples.py` 生成（校验位按 GB 11643 / Luhn
反推，保证是「真·合法号码」）：

| 文件 | 用途 | 预期命中（`cargo test --test samples_test`） |
| --- | --- | --- |
| `samples/customers.csv` | 主样本，10 行混有合法/非法/半合法数据 | 身份证 8 · 银行卡 7 · 手机号 8 · 邮箱 8 = **31** |
| `samples/orders.csv` | 18 位订单号（Luhn 不过）+ 真实卡号 | 身份证 0 · 银行卡 2 · 手机号 3 · 邮箱 3 = **8** |
| `samples/messy.log` | 日志里 PII 位置不固定 | 身份证 1 · 银行卡 1 · 手机号 1 · 邮箱 2 = **5** |
| `samples/gbk-customers.csv` | GBK 编码 + CRLF | 手机号 2，输出仍是 GBK + CRLF，字节等长 |

重新生成样本（可选 `--big-mb 100` 额外造一份大日志用于吞吐测试）：

```bash
python scripts/gen_samples.py
python scripts/gen_samples.py --big-mb 100
```

## 1.1 百万级压测（感受 Rust 的性能）

`samples/` 只放小样本（KB 级，方便看逻辑）。要看性能请用 Rust 生成器，
它按校验位算法造「真·合法」数据，百万行不到 1 秒（约 500 MB/s 写入）：

```bash
# 100 万行 ≈ 82 MB（1% 的行含身份证/手机号/银行卡，100% 的行有邮箱）
cargo run --release --example gen_data -- --rows 1000000 --out data/big-1m.csv

# 500 万行 ≈ 422 MB
cargo run --release --example gen_data -- --rows 5000000 --out data/big-5m.csv

# 也可以造日志格式
cargo run --release --example gen_data -- --rows 2000000 --out data/big-2m.log --format log

# 扫描（--dry-run = 只统计不写文件，最能体现纯扫描吞吐）
./target/release/pii-scan.exe scan data/big-1m.csv --dry-run
./target/release/pii-scan.exe scan data/big-1m.csv --force      # 额外产出 82 MB 脱敏副本
```

本机实测（release、Windows 11、E: 盘、单线程管道）：

| 场景 | 数据量 | 耗时 | 吞吐 |
| --- | --- | --- | --- |
| 纯扫描（读 + 检测，不写） | 100 万行 / 82 MB | 420 ms | **195 MB/s**（≈ 2.4M 行/s） |
| 扫描 + 脱敏写出 | 100 万行 / 82 MB | 633 ms | **130 MB/s**（≈ 1.6M 行/s） |
| 纯扫描（不写） | 500 万行 / 422 MB | 1.73 s | **244 MB/s** |
| 扫描 + 脱敏写出 | 500 万行 / 422 MB | 2.63 s | **160 MB/s**（≈ 1.9M 行/s） |
| 无命中 + 写出（纯 IO 上限） | 100 万行 / 130 MB | 298 ms | **436 MB/s** |
| 仅检测（`cargo bench`，内存数据） | 6.4 MB | 8 ms | **830 MB/s** |

峰值内存：处理 422 MB / 500 万行文件时 **7 MB**（`tasklist` 采样），
与文件大小无关 —— 报告明细上限 2000 条/文件、单行缓冲上限 8 MiB 是唯一的内存增长点。

> 性能关键点：先把「数字串长度直方图」算一次（`LineCtx`），只有存在 13–19 位连续数字的行
> 才启动正则；这一步把检测段从 116 MB/s 提到 830 MB/s（约 7 倍）。
> 另外输出文件**不做 fsync**（只 close + rename），否则 82 MB 的写出会从 150 ms 变成 3 s。

> `data/` 已在 `.gitignore` 里，压测数据不会进仓库；`samples/` 只有 KB 级演示数据。

## 1.2 Rust vs Java 实测（同一份数据、同一套规则）

`benchmark/java/` 下有两个等价的 Java 实现，都做了 GB 11643 校验位、出生日期、Luhn、
数字边界与等长脱敏，**输出与 Rust 版逐字节一致**（`cmp` 验证过 421 MB 文件）：

| 实现 | 500 万行 / 421.5 MB | 吞吐 | 相对 Rust |
| --- | --- | --- | --- |
| Rust（本仓库） | 2.17 s | 195 MB/s | 1× |
| Java · `FastScan`（byte 级直扫，无正则、无 per-line String） | 1.93 – 2.05 s | 206 – 218 MB/s | ≈ 1× |
| Java · `NaiveScan`（`readLine` + 每行 5 个 `Matcher.find` + `StringBuilder`） | 43.0 – 46.3 s | 9.1 MB/s | ≈ 21× |

结论：**差距不在「Java 慢」，而在「每行要不要造对象、正则要不要每行跑」**。
`NaiveScan` 每行要 `toLowerCase()` + 5 次 `Matcher.find()` + `ArrayList` + `StringBuilder`，
500 万行 = 500 万个 `String` + 上千万次正则调用；`FastScan` 按字节扫、复用缓冲、
只在候选行做校验，JIT 编译后与 Rust 基本同速 —— 但它已经是在用写 Rust 的方式写 Java。

公平性说明：

* `FastScan` 只实现「扫描 + 脱敏写出」，没有 GBK 回退、原子写、JSON 报告、目录并行；
  Rust 版这些都做了（对本数据集开销可忽略，但功能更多）；
* 两边都是单线程；
* Java 是单次 JVM 启动，JIT 未充分预热（2 秒就跑完），常驻 JVM 重复跑还会再快一些。

```bash
mkdir -p out
javac -encoding UTF-8 -d out benchmark/java/*.java
java -Xmx512m -cp out NaiveScan data/big-5m.csv data/j-naive.csv
java -Xmx512m -cp out FastScan  data/big-5m.csv data/j-fast.csv
```

## 1.3 1 亿条（8.6 GB）实测

```bash
cargo run --release --example gen_data -- --rows 100000000 --out data/big-100m.csv   # 8.6 GB / 100 s
```

| 实现 | 纯扫描（不写文件） | 扫描 + 写出 8.6 GB 脱敏副本 |
| --- | --- | --- |
| Rust | 33.3 / 34.0 / 35.3 s → **231–262 MB/s** | **199.1 / 206.8 s** |
| Java · `FastScan` | 33.0 / 40.1 s → 218–265 MB/s | 244.9 s |
| Java · `NaiveScan` | （CPU 主导，与含写出一致） | **1013.4 s = 16 分 53 秒** → 8.6 MB/s |

命中：身份证 100 万 · 银行卡 100 万 · 手机号 100 万 · 邮箱 1 亿（与 5M 数据同一比例）。
三份 8.6 GB 输出**逐字节一致**（`cmp` 验证）。

**怎么读这两列**

* 第一列是 CPU 能力：Rust 与 `FastScan` 在 1 亿条规模上依然等速（33–40 s，噪声范围内），
  `NaiveScan` 慢 30 倍（1013 s）；
* 第二列是 I/O 受限，不能当 CPU 指标：本机 `cp` 8.6 GB 需要 **334 s（26 MB/s）**，
  两个实现都在写满页缓存后被回刷节流，进程退出时间取决于脏页淘汰速度而不是计算速度。
  换句话说，**超过几百 MB 的输出，瓶颈从 CPU 换成了磁盘**，语言差异被完全淹没；
* 内存：Rust 扫 8.6 GB 文件峰值 **7 MB**（`tasklist` 采样），`--dry-run` 与带写出都一样。

---

## 2. 输入输出行为

```
输入：E:\work\data\customers.csv
输出：E:\work\data\customers.masked.csv                                  ← 默认产物（同目录、同格式）
报告：E:\work\data\customers.pii-report.20261209-161500.json             ← 可选（--report）
```

* 默认在扩展名前插入 `.masked`：`a.csv` → `a.masked.csv`，`app.log` → `app.masked.log`，
  无扩展名 `config` → `config.masked`；
* `--suffix .safe` 自定义后缀（`a.csv` → `a.safe.csv`）；
* 目标已存在时**默认拒绝**，要覆盖必须显式 `--force`；
* 输出先写同目录临时文件、成功后才 `rename`，中断不会留下半个文件；
* **源文件只读**，字节级不变（测试里用前后比对断言）。

脱敏策略（`--mask-strategy partial`，默认）：

| 类型 | 示例 |
| --- | --- |
| 身份证 | `11010519491231002X` → `110105********002X` |
| 银行卡 | `6222020200112233446` → `622202*********3446` |
| 手机号 | `13812345678` → `138****5678` |
| 邮箱 | `alice@corp.com` → `a****@corp.com` |

全部**等长替换**，所以 CSV 列宽、JSON 结构、引号语义、CRLF 换行都不会被破坏，
脱敏副本可以直接被原程序解析；「对脱敏结果再扫一次命中为 0」有测试断言。

需要跨文件关联（同一个值映射到同一个伪名）时用 `--mask-strategy hmac --hmac-key-file key.bin`，
输出等长的十六进制串，不可逆；换密钥则全部变化。密钥只从文件读，不进 shell 历史。

---

## 3. CLI

```text
pii-scan scan <PATH> [OPTIONS]
```

| 选项 | 说明 |
| --- | --- |
| `--suffix <SUFFIX>` | 输出后缀，默认 `.masked` |
| `--force` | 允许覆盖已存在的输出/报告 |
| `--no-mask` | 只识别，不生成副本（配合 `--report` 做纯检测） |
| `--mask-strategy <partial\|hmac>` | 脱敏策略，hmac 需配 `--hmac-key-file` |
| `--report <FILE>` / `--format <json\|md>` | 报告路径与格式 |
| `--include <GLOB>` / `--exclude <GLOB>` | 目录模式过滤，可重复 |
| `--max-file-size <SIZE>` | 目录模式单文件上限，默认 50MB（`10MB` / `1GB` 写法均可） |
| `--threads <N>` | 并行线程数，默认 CPU 核数 |
| `--min-confidence <high\|medium\|low>` | 只处理不低于该置信度的命中，默认 `medium` |
| `--rules <FILE>` | 覆盖内置规则（YAML，见 `rules/default.yaml`） |
| `--follow-links` | 跟随符号链接（默认不跟随，防软链环与越界读取） |
| `-v` / `-q` | 逐文件列出命中数 / 只输出摘要 |
| `--fail-on-findings` | 有命中时退出码 1（CI 用） |
| `--dry-run` | 只统计，不写任何文件 |

退出码：`0` 正常；`1` 有命中且指定了 `--fail-on-findings`；`2` 参数/路径错误；`3` 部分文件读取失败。

---

## 4. 检测规则与置信度

| 类型 | 规则 | 校验 | 置信度 |
| --- | --- | --- | --- |
| 身份证 | 18 位（地区码 + 出生日期 + 顺序码 + 校验位）；兼容 15 位老号 | GB 11643 校验位 + 出生日期合法性（含闰年） | 校验通过 `High`，不通过 `Medium`，15 位 `Medium` |
| 银行卡 | 13–19 位连续数字 | Luhn + 排除全同/顺序号 | Luhn 通过才报 `High` |
| 手机号 | `1[3-9]` + 9 位 | 两侧不能是数字 | 有上下文词（手机/电话/tel…）`High`，否则 `Medium` |
| 邮箱 | 常规邮箱 + 域名含点 + TLD 2–24 位 | local/domain 结构检查 | `High` |

三个降误报手段：数学校验优先、数字边界约束（等价 `(?<!\d)…(?!\d)`）、上下文关键词加权。

> `regex` crate 不支持环视，边界检查由 [`detect::digit_boundary_ok`](src/detect/mod.rs) 完成 ——
> 换来的是「永远线性时间、不会 ReDoS」，这是 Java `Pattern` 给不了的保证。

---

## 5. 测试与验证

```bash
cargo test                                  # 单元 + 集成 + 样本验收（80 条）
cargo test --test samples_test -- --nocapture   # 只看样本验收，断言失败信息是中文的
cargo clippy --all-targets -- -D warnings   # 静态检查
cargo bench                                 # 吞吐（手写计时，不依赖 criterion）
```

| 层级 | 内容 |
| --- | --- |
| 单元测试 | 四类检测器的正/负样本：校验位错、2 月 30 日、19 位长串截断、全同/顺序卡号、非法号段 |
| 属性/健壮性 | 500 组确定性伪随机字节走「分行 → 解码 → 检测 → 脱敏」全链路，不得 panic |
| 集成测试 | 真实拉起二进制：产物命名、源文件不变、覆盖保护、退出码、报告字段、目录结构 |
| 样本验收 | `samples/` 四个数据集的命中数与脱敏结果逐条断言 |

---

## 6. 已知限制（MVP 边界）

* **不做**中文姓名、地址识别（需要 NER/模型）；
* **不识别空格/连字符分组的卡号**（如 `6222 0202 0011 2233 440`）：见 `samples/messy.log`；
* 不做数据库直连、Web 界面、服务化、async、增量扫描；
* 手机号默认按 `Medium` 上报（计划稿里「无上下文 → Low」会让默认档直接漏掉手机号，
  与「默认不漏 PII」冲突，这里刻意改掉，可用 `--min-confidence low` 放宽）；
* 单文件显式指定时不受 `--max-file-size` 限制（10 GB 日志要能扫），目录模式才应用上限。

---

## 7. 目录结构

```
src/
├── main.rs        // 解析参数 → execute → 映射退出码（含 catch_unwind 兜底）
├── cli.rs         // clap derive 结构体
├── lib.rs         // 模块导出 + forbid(unsafe_code)
├── engine.rs      // 单文件/目录编排、流式扫描、并行、报告聚合
├── atomic.rs      // 临时文件 + rename 的原子写
├── read.rs        // 分块读取、按字节切行、编码探测（UTF-8 → GB18030）
├── detect/        // Detector trait + 身份证/银行卡/手机号/邮箱
├── mask.rs        // 等长脱敏 + HMAC 伪名化
├── report.rs      // JSON/Markdown 报告（永远不含明文）
├── walk.rs        // 目录遍历、glob 过滤、软链策略
├── config.rs      // 规则 YAML 加载与合并
├── progress.rs    // 仅在 TTY 下输出的进度
├── timeutil.rs    // 本地时区 ISO-8601 与日期合法性
└── error.rs       // thiserror 定义的库层错误
samples/           // 示例数据集（校验位合法）
scripts/           // 数据生成脚本（Python，生成 samples/）
benchmark/java/    // 等价 Java 实现（性能对比用，见 §1.2）
examples/          // gen_data.rs：百万级压测数据生成器
rules/default.yaml // 内置规则的可读版本
```

---

## 8. 实现说明（与计划稿的差异）

* **依赖裁剪**：计划稿里的 `walkdir` / `ignore` / `tempfile` / `indicatif` / `jiff` /
  `csv` / `criterion` / `proptest` / `assert_cmd` 全部去掉，改成标准库 + 少量核心 crate。
  原因：本机 windows-gnu 工具链缺 `as.exe`，任何依赖 `windows-link`（raw-dylib）的 crate
  都会在 `dlltool` 阶段失败；顺带也把依赖树压小了一半。
* **脱敏不重新序列化 CSV/JSON**：等长字节替换天然保持引号、逗号、CRLF 语义，
  比「解析 → 改字段 → 重新写出」更安全（不会改变引号风格），也更简单。
* **进度条**：自己用 `AtomicU64` + `\r` 写 stderr，只在 TTY 下输出。
* **大文件**：单行超过 8 MiB 会被强制切块处理，避免「一行 10 GB」把内存打爆。
