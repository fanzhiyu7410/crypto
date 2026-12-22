#!/usr/bin/env python3
"""由 bench_hw / bench_openssl 的原始输出生成 Markdown 对照表（多轮取中位数）。

用法:
  python tools/bench_table.py --hw hw1.txt hw2.txt ... --ossl o1.txt o2.txt ... [-o out.md]

列含义：software = 关闭全部加速；cryptolib = 最后一条可用的加速路径
（没有加速路径时等于 software）；比值 = cryptolib / OpenSSL。
"""
import argparse
import re
import statistics
import sys
from collections import OrderedDict

SEC = re.compile(r"^\[(.+?)\]\s*$")
VAL = re.compile(r"^\s+(.+?)\s+[\d.]+s\s+([\d.]+)\s+(MiB/s|ops/s)")
OPS = ("keygen", "sign", "verify", "agree", "exchange", "encrypt", "decrypt")


def decode(path):
    raw = open(path, "rb").read()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    return raw.decode("utf-8", "replace")


def parse(paths):
    """{(算法, 指标): {路径: [各轮数值]}}，指标为空表示吞吐量。"""
    out = OrderedDict()
    for path in paths:
        sec = None
        for line in decode(path).splitlines():
            m = SEC.match(line)
            if m:
                sec = m.group(1).replace(" PKCS1v15", "")
                continue
            m = VAL.match(line)
            if not m or sec is None:
                continue
            label, op = m.group(1).strip(), ""
            if m.group(3) == "ops/s":
                words = label.split()
                op = next((w for w in reversed(words) if w in OPS), "")
                label = " ".join(w for w in words if w != op)
            out.setdefault((sec, op), OrderedDict()).setdefault(
                label, []).append(float(m.group(2)))
    return out


def fmt(v):
    if v is None:
        return "—"
    return f"{v:.0f}" if v >= 100 else f"{v:.1f}"


def ratio(a, b):
    if a is None or not b:
        return "—"
    r = a / b
    s = f"{r:.0f}×" if r >= 10 else f"{r:.2f}×"
    return f"**{s}**" if r < 0.97 else s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hw", nargs="+", required=True)
    ap.add_argument("--ossl", nargs="*", default=[])
    ap.add_argument("-o", "--output")
    args = ap.parse_args()

    hw, ossl = parse(args.hw), parse(args.ossl)
    if not hw:
        sys.exit("未从 --hw 文件解析到任何结果")
    bulk, asym = [], []
    for (sec, op), paths in hw.items():
        med = OrderedDict((k, statistics.median(v)) for k, v in paths.items())
        soft = med.get("software")
        accel = [k for k in med if k != "software"]
        if "ARMv8-SHA512" in accel:  # 有该扩展时默认走指令版，arm64-asm 只是回退
            accel.remove("arm64-asm")
        path = accel[-1] if accel else "software"
        mine = med[path]
        ref = ossl.get((sec, op))
        ref = statistics.median(next(iter(ref.values()))) if ref else None
        row = [sec] + ([op] if op else [])
        row += [fmt(soft), path, fmt(mine), fmt(ref), ratio(mine, ref)]
        (asym if op else bulk).append("| " + " | ".join(row) + " |")

    text = ["### 摘要 / 对称（MiB/s）", "",
            "| 项目 | software | 加速路径 | cryptolib | OpenSSL | 比值 |",
            "| --- | ---: | --- | ---: | ---: | ---: |", *bulk, "",
            "### 非对称（ops/s）", "",
            "| 项目 | 指标 | software | 加速路径 | cryptolib | OpenSSL | 比值 |",
            "| --- | --- | ---: | --- | ---: | ---: | ---: |", *asym, ""]
    text = "\n".join(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        print(text)


if __name__ == "__main__":
    main()
