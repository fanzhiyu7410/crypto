# 基准测试（Android）

本机 **cryptolib** 在真机上的软实现与 ARMv8 Crypto 加速对照。口径与 Windows 文档一致：固定块大小，墙钟 ≥ min_sec。  
设备侧暂无 OpenSSL `bench_openssl`（系统无 openssl），对照以 **soft vs ARMv8** 为主；后续可交叉静态链接 OpenSSL 补成对表。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-13 |
| 设备 / SoC | AOSP on crosshatch（Pixel 3 XL），**sdm845** |
| ABI | arm64-v8a |
| Android / NDK | API 31（设备 Android 12）；NDK 30.0.16248370；`ANDROID_PLATFORM=android-28` |
| CPU Features | `aes pmull sha1 sha2 asimd crc32` |
| cryptolib | 0.3.0 **Release**（`build-android-arm64`，`bench_hw`） |
| 口径 | bulk=16 MiB，min_sec=2.0（adb 空载） |
| 原始输出 | `build-android-arm64/bench_out.txt`、`tests_out.txt` |
| 构建 | `.\tools\android_build.ps1` → `.\tools\adb_bench.ps1` |

## 对照方法

```powershell
.\tools\android_build.ps1
.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 2
```

> 单元测试：设备上 **89 通过 / 15 跳过**（跳过项依赖本机 `openssl` CLI）。

## cryptolib 结果（16 MiB，≥2s）

### 摘要 / MAC（MiB/s）

| 项目 | software | 加速 | 约差 |
| --- | ---: | ---: | ---: |
| SHA-256 | 141.7 | ARMv8-SHA2 **1048.5** | ~7.4× |
| SHA-384 | 205.3 | —（软） | — |
| SHA-512 | 205.7 | —（软） | — |
| SHA3-256 | 221.5 | —（软） | — |
| SM3 | 143.2 | —（软） | — |
| HMAC-SHA256 | 141.2 | （同 SHA-256 内核） | — |

### 对称（MiB/s）

| 项目 | software | ARMv8-AES | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | 187.8 | **1465.3** | ~7.8× |
| AES-128-CBC | 170.0 | **858.9** | ~5.1× |
| AES-128-CTR | 159.6 | **636.8** | ~4.0× |
| AES-128-GCM | 89.1 | **153.7** | ~1.7×（GHASH 仍软表；PMULL 待打开） |
| AES-192-CTR | 132.5 | **540.7** | ~4.1× |
| AES-256-CTR | 122.6 | **527.9** | ~4.3× |
| SM4-CTR | 60.5 | ttable ~138 | ~2.3×（标量 T 表，非 SM4 ISA） |

### 非对称

RSA / ECDSA / ECDH / SM2 / Ed25519 / X25519：当前均为软件 mont/window；本轮以摘要与 AES 加速为主。

## 解读要点

1. **HWCAP** 已探测 AES/PMULL/SHA2；bench 打印 `ARM:` 行。
2. **SHA-256 / AES-ECB·CTR** 有显著加速；GCM 受软 GHASH 限制，后续打开 PMULL 可再抬一截。
3. **AES 解密**（ECB/CBC）暂走软路径（加密/CTR/GCM 用 ARMv8 AES），保证 KAT 正确。
4. 与 Windows 成对 OpenSSL 对照：待设备侧 OpenSSL 或静态交叉 `bench_openssl` 就绪后补表。

## 后续

| 项 | 说明 |
| --- | --- |
| PMULL GHASH | `gcm_hw.c` 已有草稿，默认未启用；打开前补 GCM 向量加压测 |
| AES 解密 | 对齐 ARM 逆序轮密钥后切回硬件解密 |
| OpenSSL 成对 | 交叉/推送 `bench_openssl` 填完整对照表 |
| SHA-512 / SM3 | NEON 或后续专用扩展 |
