# 基准测试（Android）

> 占位文档。待 Qualcomm / 联发科等 Android arm64 设备上完成 OpenSSL × cryptolib 同口径成对测试后填写。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | — |
| 设备 / SoC | — |
| ABI | arm64-v8a |
| Android / NDK | — |
| 内存 | — |
| OpenSSL | — |
| cryptolib | — |
| 口径 | bulk=64 MiB，min_sec=3.0（同次成对） |
| 原始输出 | `bench_openssl_out.txt`、`bench_out.txt` |

## 对照方法

```bash
# 通过 adb 推送到设备后空载执行
adb push build/examples/bench_hw /data/local/tmp/
adb shell /data/local/tmp/bench_hw 67108864 3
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

> 说明：Android arm64 按 HWCAP 探测 NEON/AES/SHA2/PMULL 等扩展，缺 ISA 时回退纯 C。
