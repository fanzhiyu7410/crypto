# 基准测试（Android）

本机 **cryptolib** 在真机上的软实现与加速路径对照，并与 **OpenSSL 3.5.9** 成对比较。
口径与 Windows 文档一致：固定块大小，墙钟 ≥ min_sec；两侧统一 `-Pin` 绑最后一个大核（方案 P0）。
非对称默认 **内联 Montgomery**（无独立 mont 汇编）。

## 2026-12-17（P3 第 15 项：SHA3 ARMv8.2-SHA3 ISA 路径，待支持设备实测）

- 代码：新增 `src/digest/sha3_armv8.c`（Keccak-f[1600]，24 轮 RC iota；
  θ 用 `veor3q`（EOR3），ρ/π 按 b_src/b_rot 表用 `vshlq/vshrq + vorr` 生成旋转，
  χ 用 `veor/vand` 等价表达式）；`digest_internal.h` 声明
  `cl_keccak_armv8_available`/`cl_keccak_f1600_armv8`；`sha3.c` 的
  `keccak_f1600`/`keccak_fastloop` 在 `CL_CPU_ARM_SHA3` 且非 soft-forced 时优先走 ISA，
  否则回退 C/AVX2/soft；CMake 对该文件加 `-march=armv8.2-a+sha3`。
- 设备：Pixel 3 XL (sdm845)，`SHA3` ISA = no（仅能验证探测/回退路径）。
- 构建/测试：
  - host/soft `cmake --build` + `ctest --test-dir --output-on-failure`：通过。
  - Android arm64 构建通过（NDK clang 对该文件 `-march=armv8.2-a+sha3 -Wall -Wextra` 无警告）。
  - 设备 `cryptolib_tests`：**96 通过 / 0 失败 / 15 跳过**。
- 性能（`-Bulk 16777216 -MinSec 2 -Pin`，3 次取中位；本设备不支持 SHA3 ISA，实测为软件路径）：

| 算法 | run1 | run2 | run3 | 中位 | 基线 |
| --- | ---: | ---: | ---: | ---: | ---: |
| SHA-512 software | 213.7 | 212.8 | 212.4 | **212.8 MiB/s** | 213.3 MiB/s |
| SHA3-256 software | 221.2 | 221.3 | 221.4 | **221.3 MiB/s** | 219.8 MiB/s |

- 结论：软路径无回退（SHA-512 中位 212.8 与基线 213.3 波动内；SHA3-256 221.3 与基线 219.8 无回退）。
  ISA 路径因设备无 SHA3 扩展无法激活，性能待 ARMv8.2-SHA3 设备复测。

## 2026-04-16（P3 第 14 项：SHA-512 ARMv8.2-SHA512 ISA 路径，待支持设备实测）

- 代码：新增 `src/digest/sha512_armv8.c`（ARMv8.2 SHA-512 扩展，`vsha512hq/h2q/su0q/su1q`，
  指令序列按 OpenSSL `sha512-armv8`；`__attribute__((target("sha3")))`，
  CMake 单文件 `-march=armv8.2-a+sha3`）；`digest_internal.h` 声明；
  `sha512_hw.c` 在 aarch64 上运行时门控：`CL_CPU_ARM_SHA512` 且非 soft-forced 时走 ISA，
  否则回退 `sha512_arm64.S`/软路径。
- 设备：Pixel 3 XL (sdm845, A75 CPU7 `-Pin`)，`SHA512` ISA = no（仅能验证回退路径）。
- 构建/测试：
  - `cmake --build build-host -j 8` + `ctest --test-dir build-host --output-on-failure`：通过。
  - `cmake --build build-soft -j 8` + `ctest --test-dir build-soft --output-on-failure`：通过。
  - `cmake --build build-android-arm64 -j 8`，设备 `cryptolib_tests`：**96 通过 / 0 失败 / 15 跳过**。
- 性能（`-Bulk 16777216 -MinSec 2 -Pin`，3 次取中位；本设备不支持 SHA512 ISA，实测为回退路径无回退确认）：

| 算法 | run1 | run2 | run3 | 中位 | P13 基线 |
| --- | ---: | ---: | ---: | ---: | ---: |
| SHA-512 software | 209.9 | 214.1 | 213.3 | **213.3 MiB/s** | 210.0 MiB/s |
| SHA-512 arm64-asm(回退) | 267.4 | 265.4 | 263.8 | **265.4 MiB/s** | 268.9 MiB/s |

- 结论：回退路径无回退（波动内）。**ISA 实际性能未在本设备验证**（缺 ARMv8.2-SHA512）。
  2026-12-17 在 Apple M4（`FEAT_SHA512=1`）首次激活验证：约 **1704 MiB/s**（略超 OpenSSL 4.1），
  见 [`基准测试macOS.md`](基准测试macOS.md)；实现已改为 Mbed TLS 式 4 寄存器轮换（原 OpenSSL 5 寄存器 C 转写在 M4 上结果错误）。

## 2026-04-16（P3 第 13 项：HWCAP/HWCAP2 扩充，ARM 能力探测）

- 代码：`cpu.h` 新增 `CL_CPU_ARM_SHA3/SM3/SM4/SHA512/DOTPROD/SVE2/I8MM/BF16`；
  `cpu.c`（Linux/Android aarch64）读取 `AT_HWCAP`+`AT_HWCAP2`（含兼容宏定义），保留
  `cl_cpu_features_override()`/soft-forced 语义；`bench_hw.c` 文本/JSON 输出同步暴露新位。
- 设备：Pixel 3 XL (sdm845, A75 CPU7 `-Pin`)，特征 `aes pmull sha1 sha2 asimd crc32`
  （无 SHA512/SHA3/SM3/SM4 ISA）。
- 构建/测试：
  - `cmake --build build-host -j 8` + `ctest --test-dir build-host --output-on-failure`：通过。
  - `cmake --build build-soft -j 8` + `ctest --test-dir build-soft --output-on-failure`：通过。
  - `cmake --build build-android-arm64 -j 8`，设备 `cryptolib_tests`：**96 通过 / 0 失败 / 15 跳过**。
- 性能（`-Bulk 16777216 -MinSec 2 -Pin`，3 次取中位；本项仅探测扩充，不改算法路径）：

| 算法 | run1 | run2 | run3 | 中位 | 基线(前置) |
| --- | ---: | ---: | ---: | ---: | ---: |
| SHA-256 software | 140.2 | 139.4 | 137.1 | **139.4 MiB/s** | 139 MiB/s |
| SHA-256 ARMv8-SHA2 | 1042.5 | 1041.6 | 1049.6 | **1042.5 MiB/s** | 1041 MiB/s |
| SHA-512 software | 210.0 | 209.1 | 210.5 | **210.0 MiB/s** | 214.8 MiB/s |
| SHA-512 arm64-asm | 269.8 | 268.9 | 267.8 | **268.9 MiB/s** | 264.3 MiB/s |

- 结论：无回退（SHA-256/512 均在波动内）。新 ISA 位在本设备上按预期均为 no，仅验证了探测/回退安全；
  SHA-512/SM4/SHA3 硬件 ISA 性能待支持对应扩展的设备复测。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-15 |
| 设备 / SoC | AOSP on crosshatch（Pixel 3 XL），**sdm845**（4×A75 + 4×A55） |
| ABI | arm64-v8a |
| Android / NDK | API 31（设备 Android 12）；NDK 30.0.16248370；`ANDROID_PLATFORM=android-28` |
| CPU Features | `aes pmull sha1 sha2 asimd crc32`（无 SHA512 / SM4 ISA） |
| 绑核 | `bench_hw -Pin`：CPU 7（A75，max 2803200 kHz，governor=schedutil；生产版无 root 不可写 performance） |
| cryptolib | 0.3.0 **Release**（`build-android-arm64`，`bench_hw`） |
| OpenSSL | **3.5.9**（`tools/android_openssl.ps1` 交叉静态库 + `bench_openssl`，`-D__ANDROID_API__=28`，含 ECP_NISTZ256 / ECP_SM2P256 / AESv8 / BSAES / VPAES 等 asm） |
| 口径 | 摘要/对称 bulk=16 MiB，min_sec=2.0；非对称 min_sec=2.0；**各 3 次取中位** |
| 原始输出 | `build-android-arm64/bench_r1-3.txt`、`ossl_r1-3.txt`（各 3 次，本次全表刷新） |
| 构建 | `.\tools\android_build.ps1 -OpenSSL` → `.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 2 -Pin -Json` |

## 对照方法

```powershell
# 一次性：交叉编译 OpenSSL 3.5.9 静态库（已缓存到 deps/openssl-arm64，.gitignore 排除）
.\tools\android_openssl.ps1

# cryptolib + bench_openssl 一起出
.\tools\android_build.ps1 -OpenSSL

# 绑核成对跑 + 机器可读 JSON（P0 口径；governor 写不进则自动只做 -Pin）
.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 2 -Pin -Json

# 可选：打开独立 mont 汇编做对比（默认关；约 0.84× 于内联）
.\tools\android_build.ps1 -MontAsm -Clean
.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 2 -Pin
```

> 单元测试：设备上 **96 通过 / 0 失败 / 15 跳过**（跳过项依赖本机 `openssl` CLI）。  
> 非对称：默认热路径 = `mont_inline.h`（aarch64 为 schoolbook+REDC）。`mont_arm64.S` 仅 `-MontAsm` 启用；独立函数因调用约定慢约 15–20%。  
> `-Json`：`bench_hw` 输出 JSONL（meta + mib/ops 记录），`adb_bench.ps1` 拉回 `build-android-arm64\bench.json`，供逐次 diff。  
> ECDH 的 "agree"：一次 = 双向各一回（a→b + b→a），两侧（cryptolib `crypto_agree` ×2 / OpenSSL `EVP_PKEY_derive` ×2）同口径。

## cryptolib 结果（-Pin 绑 CPU7，3 次中位）

### 摘要 / MAC（MiB/s，16 MiB，≥2s）

| 项目 | software | 加速 | 约差 |
| --- | ---: | ---: | ---: |
| SHA-256 | 137.6 | ARMv8-SHA2 **1054** | ~7.7× |
| SHA-384 | 212.5 | arm64-asm **271** | ~1.27× |
| SHA-512 | 214.9 | arm64-asm **269** | ~1.25× |
| SHA3-256 | 221.5 | —（软 + NEON 吸收） | — |
| SM3 | 140.8 | —（软；无 BMI2/国密 ISA） | — |
| HMAC-SHA256 | 139.4 | ARMv8-SHA2 **1045** | ~7.5× |

### 对称（MiB/s，16 MiB，≥2s）

| 项目 | software | 加速路径 | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | 189.3 | ARMv8-AES **3544** | ~18.7× |
| AES-128-CBC | 169.8 | ARMv8-AES **865** | ~5.1× |
| AES-128-CTR | 164.1 | ARMv8-AES **2799** | ~17.1× |
| AES-128-GCM | 90.7 | AES+PMULL **1505** | ~16.6× |
| AES-192-CTR | 142.3 | ARMv8-AES **2448** | ~17.2× |
| AES-192-GCM | 83.8 | AES+PMULL **1393** | ~16.6× |
| AES-256-CTR | 125.4 | ARMv8-AES **2208** | ~17.6× |
| AES-256-GCM | 77.6 | AES+PMULL **1311** | ~16.9× |
| SM4-CBC | 60.4 | neon-aes **88** | ~1.47× |
| SM4-CTR | 61.3 | neon-aes **52** | ~0.85× |
| SM4-GCM | 46.9 | neon-aes **51** | ~1.09× |

> 128 位 CTR 计数器向量生成（含进位回退）后，AES-128/192/256-CTR
> 约 **2799/2448/2208 MiB/s**（约 2.0×）；SM4-CTR 去掉每批 256B 公开计数器清零后 ~61 → ~52。
> 与不绑核的历史数据一致（调度自然落大核），数字漂移 <2%。

### 非对称（ops/s，默认 = P-256/SM2 Solinas，其余内联 Montgomery）

| 项目 | 指标 | software（默认热路径） |
| --- | --- | ---: |
| RSA-2048 | keygen | 4.5 |
| RSA-2048 | sign | 289.4 |
| RSA-2048 | verify | 9249.1 |
| RSA-3072 | keygen | 0.7 |
| RSA-3072 | sign | 90.1 |
| RSA-3072 | verify | 3902.6 |
| RSA-4096 | keygen | 0.6 |
| RSA-4096 | sign | 38.2 |
| RSA-4096 | verify | 2235.4 |
| ECDSA P-256 | keygen | **19742** |
| ECDSA P-256 | sign | **14345** |
| ECDSA P-256 | verify | **9094** |
| ECDSA P-384 | keygen | 5147.5 |
| ECDSA P-384 | sign | 3660.0 |
| ECDSA P-384 | verify | 2221.2 |
| ECDSA P-521 | keygen | 1555.7 |
| ECDSA P-521 | sign | 1072.6 |
| ECDSA P-521 | verify | 658.2 |
| SM2 | keygen | **20660** |
| SM2 | sign | **11807** |
| SM2 | verify | **11662** |
| Ed25519 | keygen | 12695.0 |
| Ed25519 | sign | 12694.9 |
| Ed25519 | verify | 2926.6 |
| ECDH P-256 | agree | **8535** |
| ECDH P-384 | agree | 1943.3 |
| ECDH P-521 | agree | 554.0 |
| X25519 | agree | 3714.0 |
| SM2 KAP | exchange | **4382** |

> P-256/SM2：Solinas 专用域乘（优化方案第 9 项）：Fe 规范表示 + 512 位乘积展开折叠约简，
> 3 次中位 P-256 sign 11392 → **13498** → **13664**、
> SM2 sign 10029 → **11741** → **11856**；
> `CRYPTOLIB_FE256_NO_SOLINAS` 回退内联 Montgomery（即本表旧数字）。
>
> Solinas aarch64 汇编（优化方案第 18 项，CMake 选项 `CRYPTOLIB_FE256_SOLINAS_ASM`，默认关）：
> 叶子 `fe256_sol_mul_mod_p`/`fe256_sol_sqr_mod_p` 已完成并通过向量/单测（本表默认构建仍走内联 C）。
> 分阶段实测（同机 3M 迭代）：REDUCE 与 C 持平（38.2M vs 38.8M ops/s），
> 但 full mul 12.6M vs C 14.7M（≈0.85×）、full sqr 12.35M vs C 19.2M（≈0.64×），
> 未超过内联 C，故默认不启用；详细见优化方案第 18 项。
>
> 模 n 求逆换常数时间二进制 EGCD（优化方案第 17 项，固定 512 轮，可证安全上界）：
> P-256 sign 13664 → **14345**、verify 8755 → **9094**——
> **1.00× OpenSSL NistZ sign 14344，目标带 14000~17000 已达**。
> SM2 sign（按密钥缓存 inv(d+1)，不走该路径）/ECDH/Ed25519/RSA 数字持平（±1% 噪声）。
>
> X25519：fe51 → 可移植 C fe64（热路径 `always_inline`，fe51 保留为回退），
> 3 次中位 **2779 → 3743**（1.34×）。`taskset` 对照：大核 3760 / 小核 1803。
> 目标 6000~9000 未达：阶梯关键路径是 9 段串行域运算，C 下约 1400 cycle/轮（IPC≈1），
> 再快需 aarch64 汇编（域元素常驻寄存器 + 手工排布）。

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
> 注：此表为 Solinas 之前（内联 Montgomery 时代）的对照；P-256/SM2 现默认走 Solinas（见上表），
> 该行意义仅剩 asm 与内联 Montgomery 的差距。

## OpenSSL 成对对照（3.5.9，同核同口径，3 次中位）

摘要/对称单位 MiB/s，非对称 ops/s；"cryptolib" 取上表默认热路径（软件位 = 关闭 HW 的软路径）。

### 摘要 / MAC

| 项目 | cryptolib 加速 | OpenSSL | cryptolib 软件 | 比值（加速/OpenSSL） |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 | 1054 | 1304 | 138 | 0.81× |
| SHA-384 | 271 | 240 | 213 | 1.13× |
| SHA-512 | 269 | 238 | 215 | 1.13× |
| SHA3-256 | 222（软） | 225 | 222 | 0.98× |
| SM3 | 141（软） | 152 | 141 | 0.93× |
| HMAC-SHA256 | 1045 | 1309 | 139 | 0.80× |

### 对称

| 项目 | cryptolib 加速 | OpenSSL | cryptolib 软件 | 比值 |
| --- | ---: | ---: | ---: | ---: |
| AES-128-ECB | 3544 | 3693 | 189 | 0.96× |
| AES-128-CBC | 865 | 1810 | 170 | 0.48× |
| AES-128-CTR | 2799 | 3320 | 164 | 0.84× |
| AES-128-GCM | 1505 | 2445 | 91 | 0.62× |
| AES-192-CTR | 2448 | 2810 | 142 | 0.87× |
| AES-192-GCM | 1393 | 2163 | 84 | 0.64× |
| AES-256-CTR | 2208 | 2440 | 125 | 0.90× |
| AES-256-GCM | 1311 | 1952 | 78 | 0.67× |
| SM4-CBC | 88（neon-aes） | 95 | 60 | 0.93× |
| SM4-CTR | 52（neon-aes） | 92 | 61 | 0.57× |
| SM4-GCM | 51（neon-aes） | 94 | 47 | 0.54× |

### 非对称

| 项目 | 指标 | cryptolib | OpenSSL | 比值 |
| --- | --- | ---: | ---: | ---: |
| RSA-2048 | keygen | 4.5 | 4.6 | 1.0× |
| RSA-2048 | sign | 289.4 | 319.4 | 0.91× |
| RSA-2048 | verify | 9249.1 | 10869.7 | 0.85× |
| RSA-3072 | sign | 90.1 | 101.5 | 0.89× |
| RSA-4096 | sign | 38.2 | 44.7 | 0.85× |
| ECDSA P-256 | keygen | 19742 | 19796 | 1.00× |
| ECDSA P-256 | sign | **14345** | **14344** | **1.00×** |
| ECDSA P-256 | verify | 9094 | 4881 | 1.86× |
| ECDSA P-384 | sign | 3660.0 | 439.0 | 8.3× |
| ECDSA P-384 | verify | 2221.2 | 556.7 | 4.0× |
| ECDSA P-521 | sign | 1072.6 | 164.4 | 6.5× |
| ECDSA P-521 | verify | 658.2 | 221.2 | 3.0× |
| SM2 | keygen | 20660 | 8175 | 2.5× |
| SM2 | sign | 11807 | 5069 | 2.3× |
| SM2 | verify | 11662 | 2529 | 4.6× |
| Ed25519 | keygen | 12695.0 | 12393 | 1.02× |
| Ed25519 | sign | 12694.9 | 12399 | 1.02× |
| Ed25519 | verify | 2926.6 | 4166 | 0.70× |
| ECDH P-256 | agree（对） | 8535 | 3029 | 2.8× |
| ECDH P-384 | agree（对） | 1943.3 | 234 | 8.3× |
| ECDH P-521 | agree（对） | 554.0 | 88 | 6.3× |
| X25519 | agree（对） | 3714.0 | 3113 | 1.19× |
| SM2 KAP | exchange | 4382 | —（无 KAP API） | — |

> OpenSSL 侧说明：
>
> - P-256 走 `ECP_NISTZ256` 汇编、SM2 走 `ECP_SM2P256` 汇编；**P-384/P-521 无专用汇编**，
>   落到通用 BIGNUM 路径，故远慢于 cryptolib 的 `__int128` Montgomery（非本文档重点）。
> - RSA verify 慢于 OpenSSL（其 arm64 有 BN asm + 分窗模乘）；sign 已接近（0.91×）。
> - SM4 三件套慢于 OpenSSL 的 `SM4_ASM` 实现（本机无国密 ISA，OpenSSL 用的也是软件 asm，
>   其 CTR/GCM 框架开销更低）——见优化方案第 8 项复盘。
> - AES-GCM 差距 0.62×：OpenSSL `aesv8-gcm` 的 GHASH 反射布局更优（见解读要点 2）。
> - ECDSA P-256 sign **1.00×**（Solinas 后 0.95×，模 n 求逆换常数时间 EGCD 后追平）：
>   优化方案第 9、17 项已完成，14000~17000 目标带已达；剩余差距见第 17 项复盘（mod n 乘法链）。

## 解读要点

1. **AES-CTR**：128 位计数器向量生成 + 8 路 AESE，约 **2.2–2.8 GB/s**（AES-128 2803，已接近 ECB 的 3538）。
2. **AES-GCM**：CTR 约 2985、GHASH 约 3058，两段完全串行，理论上限约 1630；实测 1515（93%）。
   Cortex-A75 上 AESE 与 PMULL 争同一组 SIMD 端口，实测 C 级“CTR/GHASH 交错”反而降到 1420，
   因此 GCM 的下一步只能换 GHASH 算法（如 4 块 Montgomery 归约）或等新核。
3. **CBC ≠ ECB**：链式串行 AESE；约 ECB/4（OpenSSL 的 `aesv8` CBC 亦然但其 8 块链更紧凑，0.47× 差距正常）。
4. **SHA-384/512**：无 SHA512 ISA；`sha512_arm64.S` 约 **+26%**（213 → 269），且反超 OpenSSL 通用实现（1.12×）。
5. **SM4**：无国密 ISA；neon-aes 位切片 CBC ~1.44×，但 CTR/GCM 框架开销吃掉收益，整体仍落后 OpenSSL 0.55~0.92×。
6. **非对称**：P-256/SM2 默认 Solinas 快速约简（第 9 项）；模 n 求逆走常数时间二进制 EGCD（第 17 项，
   512 轮固定，比 Fermat 链省 ~3.4µs）；其余曲线内联 schoolbook+REDC；开启 `-MontAsm` 约慢 15–20%（调用/保存寄存器）。

## 后续（收益排序）

| 项 | 说明 |
| --- |
| ~~P-256/SM2 专用域乘~~ | ✅ 已做（Solinas）：sign 11392 → **13664**；平方路径 fe_solinas_sqr512（16→10 乘积） |
| ~~模 n 求逆换常数时间 EGCD~~ | ✅ 已做（优化方案第 17 项）：P-256 sign 13664 → **14345**（1.00× NistZ 14344，目标带已达）；verify 8755 → 9094 |
| SHA-512 asm 再调 | 消息调度挪 NEON（整数发射已饱和），目标 320~350 |
| SM4 NEON 位切片 | 已实现（neon-aes：4 块并行 + nibble 表 S 盒 + vaeseq SubBytes 仿射等价）；CTR/GCM 框架开销待复盘 |
| AES-GCM 换归约 | 现 CTR/GHASH 串行已达 93% 上限；需 4 块 Montgomery 归约或新核 |
| RSA 1024/2048 半模 asm | 对标 x64（OpenSSL sign 316 是标尺） |
| fe521 9 肢寄存器 CIOS | P-521 仍走数组路径 |
| X25519 aarch64 汇编 | C fe64 已开（2779 → 3743）；6000+ 需汇编（寄存器常驻阶梯） |
| ~~OpenSSL 成对~~ | ✅ 已做：`tools/android_openssl.ps1` + `bench_openssl`（3.5.9，上表） |
