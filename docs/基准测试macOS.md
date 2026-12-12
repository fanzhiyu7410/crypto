# 基准测试（macOS）

> 占位文档。待 Apple Silicon / Intel Mac 上完成 OpenSSL × cryptolib 同口径成对测试后填写。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | — |
| 机型 / SoC | — |
| CPU 架构 | arm64 / x86_64 |
| 内存 | — |
| OpenSSL | — |
| cryptolib | — |
| 口径 | bulk=64 MiB，min_sec=3.0（同次成对） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |

## 对照方法

```bash
# 务必空载
./tools/bench_pair.ps1 64MB 3.0   # PowerShell 7
# 或：
bash tools/bench_pair.sh 67108864 3.0   # 若提供 sh 版本
```

## OpenSSL 原始结果

| 项目 | MiB/s | iters |
| --- | ---: | ---: |
| 待测 | — | — |

## cryptolib 原始结果

| 项目 | 路径 | MiB/s | iters |
| --- | --- | ---: | ---: |
| 待测 | — | — | — |

## 对照与解读

| 项目 | OpenSSL | cryptolib | 约差 |
| --- | ---: | ---: | --- |
| 待测 | — | — | — |

> 说明：Apple Silicon 走 aarch64 路径（NEON + AES/SHA2/SHA3/PMULL），当前先验证软实现与通用加速，专用汇编后续补充。
