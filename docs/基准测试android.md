# 基准测试（Android）

本机 **cryptolib** 在真机上的软实现与加速路径对照。口径与 Windows 文档一致：固定块大小，墙钟 ≥ min_sec。  
设备侧暂无 OpenSSL `bench_openssl`（系统无 openssl）；对称以 **soft vs ARMv8** 为主；非对称默认 **内联 Montgomery**（无独立 mont 汇编）。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-13 |
| 设备 / SoC | AOSP on crosshatch（Pixel 3 XL），**sdm845** |
| ABI | arm64-v8a |
| Android / NDK | API 31（设备 Android 12）；NDK 30.0.16248370；`ANDROID_PLATFORM=android-28` |
| CPU Features | `aes pmull sha1 sha2 asimd crc32`（无 SHA512 / SM4 ISA） |
| cryptolib | 0.3.0 **Release**（`build-android-arm64`，`bench_hw`） |
| 口径 | 摘要/对称 bulk=16 MiB，min_sec=2.0；非对称 min_sec=2.0 |
| 原始输出 | `build-android-arm64/bench_out.txt`、`tests_out.txt` |
| 构建 | `.\tools\android_build.ps1` → `.\tools\adb_bench.ps1` |

## 对照方法

```powershell
.\tools\android_build.ps1
.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 2

# 可选：打开独立 mont 汇编做对比（默认关；约 0.84× 于内联）
.\tools\android_build.ps1 -MontAsm -Clean
.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 2
```

> 单元测试：设备上 **89 通过 / 15 跳过**（跳过项依赖本机 `openssl` CLI）。  
> 非对称：默认热路径 = `mont_inline.h`（aarch64 为 schoolbook+REDC）。`mont_arm64.S` 仅 `-MontAsm` 启用；独立函数因调用约定慢约 15–20%。

## cryptolib 结果

### 摘要 / MAC（MiB/s，16 MiB，≥2s）

| 项目 | software | 加速 | 约差 |
| --- | ---: | ---: | ---: |
| SHA-256 | 139.2 | ARMv8-SHA2 **~1060** | ~7.6× |
| SHA-384 | 213.8 | arm64-asm **~238** | ~1.11× |
| SHA-512 | 213.8 | arm64-asm **~237** | ~1.11× |
| SHA3-256 | 220.6 | —（软 + NEON 吸收） | — |
| SM3 | 141.4 | —（软；无 BMI2/国密 ISA） | — |
| HMAC-SHA256 | 139.1 | ARMv8-SHA2 **~1050** | ~7.5× |

### 对称（MiB/s，16 MiB，≥2s）

| 项目 | software | 加速路径 | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | 189.1 | ARMv8-AES **~3536** | ~18.7× |
| AES-128-CBC | 166.8 | ARMv8-AES **~868** | ~5.2× |
| AES-128-CTR | 152.6 | ARMv8-AES **~1384** | ~9.1× |
| AES-128-GCM | 89.1 | AES+PMULL **~1383** | ~15.5× |
| AES-192-CTR | 133.7 | ARMv8-AES **~1321** | ~9.9× |
| AES-192-GCM | 82.1 | AES+PMULL **~1300** | ~15.8× |
| AES-256-CTR | 119.3 | ARMv8-AES **~1234** | ~10.3× |
| AES-256-GCM | 76.2 | AES+PMULL **~1215** | ~15.9× |
| SM4-CBC | 60.8 | neon-ttable **~88** | ~1.44× |
| SM4-CTR | 59.4 | neon-ttable **~115** | ~1.9× |
| SM4-GCM | 46.6 | neon-ttable **~113** | ~2.4× |

### 非对称（ops/s，默认 = 内联 Montgomery）

| 项目 | 指标 | software（默认热路径） |
| --- | --- | ---: |
| RSA-2048 | keygen | 3.8 |
| RSA-2048 | sign | 285.5 |
| RSA-2048 | verify | 9182 |
| RSA-3072 | keygen | 1.1 |
| RSA-3072 | sign | 90.0 |
| RSA-3072 | verify | 3850 |
| RSA-4096 | keygen | 0.3 |
| RSA-4096 | sign | 38.1 |
| RSA-4096 | verify | 2257 |
| ECDSA P-256 | keygen | **14049** |
| ECDSA P-256 | sign | **11410** |
| ECDSA P-256 | verify | **7132** |
| ECDSA P-384 | keygen | 4953 |
| ECDSA P-384 | sign | 3646 |
| ECDSA P-384 | verify | 2214 |
| ECDSA P-521 | keygen | 1542 |
| ECDSA P-521 | sign | 1086 |
| ECDSA P-521 | verify | 662 |
| SM2 | keygen | **13899** |
| SM2 | sign | **9927** |
| SM2 | verify | **8660** |
| Ed25519 | keygen | 11980 |
| Ed25519 | sign | 12696 |
| Ed25519 | verify | 2955 |
| ECDH P-256 | agree | **6412** |
| ECDH P-384 | agree | 1954 |
| ECDH P-521 | agree | 558 |
| X25519 | agree | 2779 |
| SM2 KAP | exchange | **3263** |

### 可选：`-MontAsm` 时 soft vs arm64-mont

| 项目 | 指标 | software | arm64-mont | 约差 |
| --- | --- | ---: | ---: | ---: |
| ECDSA P-256 | sign | 11462 | 9660 | ~0.84× |
| ECDSA P-256 | verify | 7105 | 6006 | ~0.85× |
| SM2 | sign | 9958 | 9295 | ~0.93× |
| SM2 | verify | 8641 | 7523 | ~0.87× |
| ECDH P-256 | agree | 6424 | 5362 | ~0.83× |
| SM2 KAP | exchange | 3251 | 2845 | ~0.88× |

> 约差 = asm / software。`mont_arm64.S` 已重写（a/b/m 常驻、交织 mul），仍慢于 `always_inline`，故 **默认关闭**。

## 解读要点

1. **AES-CTR/GCM**：ARMv8 寄存器 CTR + 8 路 AESE；约 **1380+ MiB/s**。
2. **CBC ≠ ECB**：链式串行 AESE；约 ECB/4。
3. **SHA-384/512**：无 SHA512 ISA；`sha512_arm64.S` 约 +11%。
4. **SM4**：无国密 ISA；neon T 表。
5. **非对称**：P-256/SM2 默认内联 schoolbook+REDC；开启 `-MontAsm` 约慢 15–20%（调用/保存寄存器）。

## 后续（收益排序）

| 项 | 说明 |
| --- | --- |
| P-256/SM2 专用域乘 | Solinas/快速约化，目标超过通用 Mont |
| AES-CTR 贴近 ECB | NEON 计数器与轮函数交织 |
| SHA-512 asm 再调 | 目标接近软实现 1.5×+ |
| SM4 aarch64 汇编 T 表 | 对标 `sm4_x64.S` |
| RSA 1024/2048 半模 asm | 对标 x64 |
| fe521 9 肢寄存器 CIOS | P-521 仍走数组路径 |
| X25519 C fe64 | 过 RFC7748 后再开 |
| OpenSSL 成对 | 交叉推送 `bench_openssl` |
