#!/usr/bin/env python3
"""生成 pii-scan 的示例数据集（确定性输出，可重复运行）。

为什么用脚本而不是把 CSV 直接写死：
  身份证要过 GB 11643 校验位、银行卡要过 Luhn 校验，手写 18 位数字 99% 校验不过，
  导致「正样本」实际是 Medium/被丢弃，看示例的人会以为工具没工作。
  这里按算法反推校验位，保证样本是「真·合法号码」。

用法：
    python scripts/gen_samples.py                # 只生成 samples/ 下的演示数据
    python scripts/gen_samples.py --big-mb 100    # 额外生成 samples/big.log（约 100 MB，用于测吞吐）
"""

from __future__ import annotations

import argparse
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"

# ---------------------------------------------------------------- 校验位算法


def id_check_digit(first17: str) -> str:
    """GB 11643-1999：加权求和后按余数查校验码表。"""
    weights = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
    table = "10X98765432"
    total = sum(int(c) * w for c, w in zip(first17, weights))
    return table[total % 11]


def make_id(region: str, birth: str, seq: str) -> str:
    """拼一个校验位合法的 18 位身份证号。"""
    body = f"{region}{birth}{seq}"
    assert len(body) == 17, body
    return body + id_check_digit(body)


def luhn_digit(prefix: str) -> str:
    """反推 Luhn 校验位：从右往左隔位翻倍。"""
    total = 0
    for i, ch in enumerate(reversed(prefix)):
        d = int(ch)
        if i % 2 == 0:  # 校验位位于最右，因此前缀最右一位需要翻倍
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def make_card(prefix: str) -> str:
    return prefix + luhn_digit(prefix)


def make_non_luhn_number(prefix: str) -> str:
    """拼一个「Luhn 一定不通过」的等长数字串（用于 18 位订单号这类应有的不命中样本）。"""
    good = luhn_digit(prefix)
    bad = str((int(good) + 1) % 10)
    return prefix + bad


# ---------------------------------------------------------------- 数据定义

# (姓名, 身份证, 手机, 卡号, 邮箱, 备注)
CUSTOMERS = [
    (
        "张伟",
        make_id("110105", "19900307", "123"),
        "13812345678",
        make_card("622202020011223344"),
        "zhangwei@corp.com",
        "正常客户，四类信息齐全",
    ),
    (
        "李娜",
        make_id("310101", "19881225", "456"),
        "13900001111",
        make_card("411111111111111"),
        "li.na@example.com.cn",
        "域名带二级后缀",
    ),
    (
        "王强",
        make_id("440305", "20000229", "789"),
        "15812345678",
        make_card("621226123456789012"),
        "wangqiang@mail.example.org",
        "2000-02-29 闰日出生",
    ),
    (
        "赵敏",
        make_id("510107", "19750816", "321"),
        "18600002222",
        make_card("530949000000000000"),
        "zhaomin@test.io",
        "19 位卡号",
    ),
    (
        "陈晨",
        "11010519900307123" + "1",  # 故意把校验位改成 1 -> 校验失败，置信度降为 Medium
        "17712345678",
        make_card("622848000000000"),
        "chenchen@corp.com",
        "身份证校验位错误，仍会被识别（Medium）",
    ),
    (
        "刘洋",
        make_id("330106", "19951130", "654"),
        "12812345678",  # 非法号段 -> 不应命中
        make_card("6225880000000000"),
        "liuyang@corp.com",
        "手机号段非法，不应命中",
    ),
    (
        "孙悦",
        make_id("420111", "19820704", "987"),
        "13812345678",
        "4111111111111112",  # Luhn 不通过 -> 不应命中
        "sunyue@corp",
        "邮箱缺 TLD、卡号 Luhn 不过，均不应命中",
    ),
    (
        "周涛",
        "",
        "13812345678",
        "",
        "zhoutao@corp.com",
        "只有手机号和邮箱",
    ),
    (
        "吴敏",
        "",
        "",
        "",
        "",
        "一行干净数据，不应产生任何命中",
    ),
    (
        "郑凯",
        make_id("110108", "19991201", "246"),
        "19912345678",
        make_card("622260000000000000"),
        "zheng.kai@sub.corp.com",
        "手机号为 199 号段，19 位卡号",
    ),
]

ORDERS_HEADER = "order_id,user_phone,ship_email,pay_card,amount,created_at"
# 订单号是 18 位纯数字：不能因为「像身份证/银行卡」就误报
# 订单号故意选「Luhn 一定不过」的 18 位数字：用来证明长数字串不会被当成银行卡
ORDER_IDS = [make_non_luhn_number(f"2026120900000000{i}") for i in range(1, 5)]
ORDERS = [
    (ORDER_IDS[0], "13812345678", "a@corp.com", make_card("6222020000000000"), "88.00", "2026-12-09 10:00:01"),
    (ORDER_IDS[1], "13900001111", "b@corp.com", make_card("411111111111111"), "12.34", "2026-12-09 10:00:02"),
    (ORDER_IDS[2], "", "", "", "0.00", "2026-12-09 10:00:03"),
    (ORDER_IDS[3], "15812345678", "c@example.com", "", "256.00", "2026-12-09 10:00:04"),
]


def write_text(path: Path, body: str, encoding: str = "utf-8", crlf: bool = False) -> None:
    if crlf:
        body = body.replace("\n", "\r\n")
    path.write_bytes(body.encode(encoding))


def gen_customers() -> None:
    lines = ["姓名,身份证号,手机号,银行卡号,邮箱,备注"]
    for name, pid, phone, card, email, note in CUSTOMERS:
        lines.append(f"{name},{pid},{phone},{card},{email},{note}")
    write_text(SAMPLES / "customers.csv", "\n".join(lines) + "\n")


def gen_orders() -> None:
    lines = [ORDERS_HEADER]
    for row in ORDERS:
        lines.append(",".join(row))
    write_text(SAMPLES / "orders.csv", "\n".join(lines) + "\n", crlf=True)


def gen_log() -> None:
    lines = [
        f'2026-12-09T10:00:01Z INFO  user=zhangwei@corp.com id={make_id("110105", "19900307", "123")} '
        f"card={make_card('622202020011223344')} ip=10.1.2.3",
        "2026-12-09T10:00:02Z INFO  联系电话: 13812345678，已绑定银行卡 6222 0202 0011 2233 440",
        "2026-12-09T10:00:03Z DEBUG order=202612090000000012 elapsed=3ms msg=\"ok\"",
        "2026-12-09T10:00:04Z WARN  mail delivery failed for li.na@example.com.cn (retry 2)",
        "2026-12-09T10:00:05Z INFO  无敏感信息的一行：handler=order.create status=200",
    ]
    write_text(SAMPLES / "messy.log", "\n".join(lines) + "\n")


def gen_gbk() -> None:
    """GBK + CRLF：验证编码探测与换行保留。"""
    lines = ["姓名,手机号,备注", "张三,13812345678,GBK 文件", "李四,13900001111,中文不能乱码"]
    write_text(SAMPLES / "gbk-customers.csv", "\n".join(lines) + "\n", encoding="gbk", crlf=True)


def gen_big_log(mb: int) -> None:
    """生成大日志用于吞吐测试：命中率约 0.5%，其余是无关内容。"""
    path = SAMPLES / "big.log"
    target = mb * 1024 * 1024
    rng = random.Random(42)
    written = 0
    with path.open("w", encoding="utf-8", newline="\n") as f:
        i = 0
        while written < target:
            i += 1
            if i % 200 == 0:
                line = (
                    f"2026-12-09T10:00:00Z INFO user=user{i}@corp.com "
                    f"id={make_id('110105', '19900307', f'{i % 1000:03d}')} ip=10.0.0.{i % 255}\n"
                )
            else:
                line = (
                    f"2026-12-09T10:00:00Z DEBUG handler=order.create rid={i:012d} "
                    f"elapsed={rng.randint(1, 9)}ms msg=\"ok\" payload={'x' * 40}\n"
                )
            f.write(line)
            written += len(line.encode("utf-8"))
    print(f"  samples/big.log  {path.stat().st_size / 1024 / 1024:.1f} MB")


def main() -> None:
    parser = argparse.ArgumentParser(description="生成 pii-scan 示例数据")
    parser.add_argument("--big-mb", type=int, default=0, help="额外生成 N MB 的 samples/big.log")
    args = parser.parse_args()

    SAMPLES.mkdir(parents=True, exist_ok=True)
    gen_customers()
    gen_orders()
    gen_log()
    gen_gbk()
    print("已生成：")
    for name in ("customers.csv", "orders.csv", "messy.log", "gbk-customers.csv"):
        p = SAMPLES / name
        print(f"  samples/{name}  {p.stat().st_size} B")

    if args.big_mb > 0:
        gen_big_log(args.big_mb)


if __name__ == "__main__":
    main()
