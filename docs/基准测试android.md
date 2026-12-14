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

> 单元测试：设备上 **90 通过 / 15 跳过**（跳过项依赖本机 `openssl` CLI）。  
> 非对称：默认热路径 = `mont_inline.h`（aarch64 为 schoolbook+REDC）。`mont_arm64.S` 仅 `-MontAsm` 启用；独立函数因调用约定慢约 15–20%。

## cryptolib 结果

### 摘要 / MAC（MiB/s，16 MiB，≥2s）

| 项目 | software | 加速 | 约差 |
| --- | ---: | ---: | ---: |
| SHA-256 | 139.7 | ARMv8-SHA2 **~1055** | ~7.6× |
| SHA-384 | 214.3 | arm64-asm **~270** | ~1.26× |
| SHA-512 | 212.9 | arm64-asm **~269** | ~1.26× |
| SHA3-256 | 221.6 | —（软 + NEON 吸收） | — |
| SM3 | 141.7 | —（软；无 BMI2/国密 ISA） | — |
| HMAC-SHA256 | 140.0 | ARMv8-SHA2 **~1057** | ~7.6× |

### 对称（MiB/s，16 MiB，≥2s）

| 项目 | software | 加速路径 | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | 189.4 | ARMv8-AES **~3565** | ~18.8× |
| AES-128-CBC | 166.3 | ARMv8-AES **~869** | ~5.2× |
| AES-128-CTR | 166.6 | ARMv8-AES **~2819** | ~16.9× |
| AES-128-GCM | 88.2 | AES+PMULL **~1517** | ~17.2× |
| AES-192-CTR | 143.9 | ARMv8-AES **~2477** | ~17.2× |
| AES-192-GCM | 81.6 | AES+PMULL **~1410** | ~17.3× |
| AES-256-CTR | 126.1 | ARMv8-AES **~2201** | ~17.5× |
| AES-256-GCM | 75.6 | AES+PMULL **~1323** | ~17.5× |
| SM4-CBC | 60.9 | neon-aes **~87** | ~1.44× |
| SM4-CTR | 61.4 | neon-aes **~52** | ~0.85× |
| SM4-GCM | 46.6 | neon-aes **~50** | ~1.08× |

> 本次：128 位 CTR 计数器改为向量生成（含进位回退），AES-128/192/256-CTR
> 从 ~1394/1334/1265 提升到 **~2819/2477/2201 MiB/s**（约 2.0×）；
> SM4-CTR 去掉每批 256B 的公开计数器清零后 ~61 → ~52（neon-aes 位切片实测更低）。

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
| X25519 | agree | **3737** |
| SM2 KAP | exchange | **3263** |

> X25519：fe51 → 可移植 C fe64（热路径 `always_inline`，fe51 保留为回退），
> 3 次中位 **2779 → 3737**（1.34×）。`taskset` 对照：大核 3760 / 小核 1803
> （未绑核时多落大核）。目标 6000~9000 未达：阶梯关键路径是 9 段串行域运算，
> C 下约 1400 cycle/轮（IPC≈1），再快需 aarch64 汇编（域元素常驻寄存器 + 手工排布）。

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

1. **AES-CTR**：128 位计数器向量生成 + 8 路 AESE，约 **2.2–2.8 GB/s**（AES-128 2819，已接近 ECB 的 3565）。
2. **AES-GCM**：CTR 约 2985、GHASH 约 3058，两段完全串行，理论上限约 1630；实测 1517（93%）。
   Cortex-A75 上 AESE 与 PMULL 争同一组 SIMD 端口，实测 C 级“CTR/GHASH 交错”反而降到 1420，
   因此 GCM 的下一步只能换 GHASH 算法（如 4 块 Montgomery 归约）或等新核。
3. **CBC ≠ ECB**：链式串行 AESE；约 ECB/4。
4. **SHA-384/512**：无 SHA512 ISA；`sha512_arm64.S` 约 **+26%**（213 → 269），
   已去掉轮末 mov、Maj 压到 4 条；剩余瓶颈是整数发射带宽（约 2.4 IPC），
   再快需要把消息调度挪到 NEON。
5. **SM4**：无国密 ISA；aarch64 目前仍是标量 T 表（`sm4_crypt8`），NEON 位切片是 3–4× 的唯一路径。
6. **非对称**：P-256/SM2 默认内联 schoolbook+REDC；开启 `-MontAsm` 约慢 15–20%（调用/保存寄存器）。

## 后续（收益排序）

| 项 | 说明 |
| --- | --- |
| P-256/SM2 专用域乘 | Solinas/快速约化，目标超过通用 Mont |
| SHA-512 asm 再调 | 消息调度挪 NEON（整数发射已饱和），目标 320~350 |
| SM4 NEON 位切片 | 已实现（neon-aes：4 块并行 + nibble 表 S 盒 + vaeseq SubBytes 仿射等价） |
| AES-GCM 换归约 | 现 CTR/GHASH 串行已达 93% 上限；需 4 块 Montgomery 归约或新核 |
| RSA 1024/2048 半模 asm | 对标 x64 |
| fe521 9 肢寄存器 CIOS | P-521 仍走数组路径 |
| X25519 aarch64 汇编 | C fe64 已开（2779 → 3737）；6000+ 需汇编（寄存器常驻阶梯） |
| OpenSSL 成对 | 交叉推送 `bench_openssl` |
