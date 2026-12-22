# 基准测试（Windows / x86-64）

**cryptolib** 与 **OpenSSL** 在同一台机器上的对照。两边口径一致：固定块大小，墙钟循环直到 ≥ min_sec。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-22 |
| CPU | Intel i7-11700（Rocket Lake；AVX-512 / VAES / VPCLMUL / GFNI / IFMA / SHA-NI / ADX） |
| OS | Windows（10.0.26300） |
| 编译器 | GCC 13.2，Release |
| OpenSSL | 3.5.9（`bench_openssl`） |
| 口径 | bulk = 16 MiB，min_sec = 1.0，空载，与 OpenSSL 交替各跑三轮取中位数 |

```powershell
.\build\examples\bench_hw.exe 16777216 1.0
.\build\examples\bench_openssl.exe 16777216 1.0
# 只跑一项
.\build\examples\bench_hw.exe 16777216 1.0 -Only SHA-512
```

单测：113 通过 / 0 失败。优化思路见 [`优化方案windows.md`](优化方案windows.md)；表格由 `tools/bench_table.py` 生成。

## 结果

比值 = cryptolib / OpenSSL；**加粗**表示低于 0.97×。ECDH / X25519 的 agree 为双向各一次计 1 op。

### 摘要 / 对称（MiB/s）

| 项目 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | ---: | --- | ---: | ---: | ---: |
| SHA-256 | 308 | SHA-NI | 1716 | 1745 | 0.98× |
| SHA-384 | 487 | AVX512-BMI2 | 861 | 793 | 1.09× |
| SHA-512 | 483 | AVX512-BMI2 | 869 | 805 | 1.08× |
| SHA3-256 | 394 | AVX2 | 498 | 468 | 1.06× |
| SM3 | 295 | x64-asm-BMI2 | 360 | 203 | 1.77× |
| HMAC-SHA256 | 323 | SHA-NI | 1693 | 1662 | 1.02× |
| AES-128-ECB | 376 | VAES | 10199 | 9008 | 1.13× |
| AES-128-CBC | 313 | AES-NI | 2244 | 2031 | 1.10× |
| AES-128-CTR | 344 | VAES | 11064 | 8627 | 1.28× |
| AES-128-GCM | 214 | VAES+VPCLMUL | 11114 | 10308 | 1.08× |
| AES-192-CTR | 301 | VAES | 11094 | 8575 | 1.29× |
| AES-192-GCM | 192 | VAES+VPCLMUL | 10480 | 10752 | 0.97× |
| AES-256-CTR | 263 | VAES | 11131 | 8013 | 1.39× |
| AES-256-GCM | 179 | VAES+VPCLMUL | 10726 | 10424 | 1.03× |
| SM4-CBC | 99.1 | avx512-gfni | 165 | 122 | 1.35× |
| SM4-CTR | 102 | avx512-gfni | 1111 | 130 | 8.55× |
| SM4-GCM | 87.6 | avx512-gfni | 1192 | 134 | 8.91× |

### 非对称（ops/s）

| 项目 | 指标 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| RSA-2048 | keygen | 16.3 | AVX512-IFMA | 27.5 | 27.1 | 1.01× |
| RSA-2048 | sign | 915 | AVX512-IFMA | 3640 | 4002 | **0.91×** |
| RSA-2048 | verify | 29103 | AVX512-IFMA | 89622 | 57877 | 1.55× |
| RSA-3072 | keygen | 2.1 | AVX512-IFMA | 8.5 | 6.1 | 1.39× |
| RSA-3072 | sign | 295 | AVX512-IFMA | 1407 | 1387 | 1.01× |
| RSA-3072 | verify | 13750 | AVX512-IFMA | 34950 | 29207 | 1.20× |
| RSA-4096 | keygen | 1.7 | AVX512-IFMA | 4.2 | 1.5 | 2.80× |
| RSA-4096 | sign | 120 | AVX512-IFMA | 654 | 670 | 0.98× |
| RSA-4096 | verify | 6706 | AVX512-IFMA | 27759 | 17635 | 1.57× |
| ECDSA P-256 | keygen | 35875 | AVX512-IFMA | 97441 | 51496 | 1.89× |
| ECDSA P-256 | sign | 32570 | AVX512-IFMA | 78603 | 42947 | 1.83× |
| ECDSA P-256 | verify | 18483 | AVX512-IFMA | 54239 | 16109 | 3.37× |
| ECDSA P-384 | keygen | 13197 | AVX512-IFMA | 13998 | 1226 | 11× |
| ECDSA P-384 | sign | 9605 | AVX512-IFMA | 9694 | 1189 | 8.15× |
| ECDSA P-384 | verify | 6190 | AVX512-IFMA | 6028 | 1450 | 4.16× |
| ECDSA P-521 | keygen | 4316 | AVX512-IFMA | 4299 | 542 | 7.94× |
| ECDSA P-521 | sign | 3177 | AVX512-IFMA | 3186 | 525 | 6.07× |
| ECDSA P-521 | verify | 2103 | AVX512-IFMA | 2156 | 670 | 3.22× |
| SM2 sign | keygen | 42808 | AVX512-IFMA | 89982 | 2865 | 31× |
| SM2 sign | sign | 39523 | AVX512-IFMA | 84976 | 2738 | 31× |
| SM2 sign | verify | 22750 | AVX512-IFMA | 58135 | 3231 | 18× |
| Ed25519 | keygen | 70014 | AVX512-IFMA | 70876 | 29669 | 2.39× |
| Ed25519 | sign | 55732 | AVX512-IFMA | 57600 | 29067 | 1.98× |
| Ed25519 | verify | 24470 | AVX512-IFMA | 24259 | 10122 | 2.40× |
| ECDH P-256 | keygen | 34288 | AVX512-IFMA | 96446 | 50454 | 1.91× |
| ECDH P-256 | agree | 12628 | AVX512-IFMA | 40011 | 9802 | 4.08× |
| ECDH P-384 | keygen | 12710 | AVX512-IFMA | 13075 | 1295 | 10× |
| ECDH P-384 | agree | 4584 | AVX512-IFMA | 4658 | 618 | 7.54× |
| ECDH P-521 | keygen | 4384 | AVX512-IFMA | 4290 | 542 | 7.91× |
| ECDH P-521 | agree | 1712 | AVX512-IFMA | 1726 | 277 | 6.23× |
| X25519 | keygen | 70181 | AVX512-IFMA | 72640 | 30582 | 2.38× |
| X25519 | agree | 12114 | AVX512-IFMA | 17508 | 16995 | 1.03× |
| SM2 key exchange KAP | exchange | 7627 | AVX512-IFMA | 16767 | — | — |
| SM2 encrypt | encrypt | 6485 | AVX512-IFMA | 15504 | 1490 | 10× |
| SM2 encrypt | decrypt | 7320 | AVX512-IFMA | 18882 | 2969 | 6.36× |

## 读数注意

- 两个程序先后运行，睿频和后台负载会带来约 ±10% 波动。AES 的 ECB/CTR/GCM 在 16 MiB 下受内存带宽限制，后台有负载时可从 11 GiB/s 掉到 8 GiB/s，单轮偏低请用 `-Only` 复测。
- 非对称表是私钥运算改成常数时间之后重测的，当时整机比测对称表时慢约 5–10%（OpenSSL 同样变慢），请以比值为准。
- RSA 各行是私钥运算改成常数时间之后单独重测的。RSA-2048 签名本轮为 0.91×，此前记录为 1.01×；同机交替对比改动前后，签名只慢约 0–2%，其余差异来自 OpenSSL 各次测量之间的波动（3425–4002 ops/s）。
- RSA keygen 是随机素数搜索，样本只有几十次，方差很大，不宜据此下结论。
- 小包 AES-GCM（4 KiB）约 6.8–8.5 GiB/s，AES-256 略低于 OpenSSL（约 8.4 GiB/s），差距来自每次调用的密钥幂建表。
- P-384 / P-521 在 x86 上没有专用汇编，software 与加速两列是同一实现。

## 主要实现

| 算法 | 实现 |
| --- | --- |
| SHA-384/512 | `sha512_x86.c`：双块 ymm 并行消息扩展；AVX-512VL 下轮函数也在 xmm 中（`vprorq` + `vpternlogq`），AVX2 下为 BMI2 标量轮 |
| AES-CBC 加密 | 末轮密钥并入下一块明文，关键路径只剩 AESENC |
| AES-GCM | `aes_vaes.c`：512 B 窗口，VAES 与 VPCLMUL 交织，一次约化 |
| SM3 / SM4 | BMI2 汇编 / AVX-512 GFNI |
| RSA | AVX-512 IFMA，CRT 双流，常数时间固定窗（`ct_table.c`） |
| P-256 / SM2 | Montgomery（MULX/ADX），常数时间固定窗标量乘（`ct_scalar.inc.h`），safegcd 求逆 |
| X25519 | 4×64 位 MULX/ADX 阶梯，互不依赖的乘法相邻排布 |

## 安全性说明

- ECDSA、ECDH、SM2（签名、加解密、密钥交换）和密钥生成中，涉及私钥与 nonce 的运算是常数时间的：窗口数固定、取表时扫描整行、模加减无分支。CI 用 valgrind 检查 Linux 上生成的机器码，x86-64 与 arm64、gcc 与 clang 都没有发现依赖秘密的分支或下标；Windows、Android 和 macOS 的产物源码相同，但没有单独检查。
- 验签只处理公开数据，仍用更快的变时算法。
- 剩余的已知泄露：标量最高 32 位全为零时会少处理一个肢，概率 2^-32；这项检查不覆盖功耗、电磁和故障攻击。
- RSA 签名、解密，以及导入密钥时推导 `dp`/`dq`/`qinv`，同样是常数时间的：固定窗口、取表扫描整张表、指数按模数整宽处理，CRT 约减与重组不对秘密分支。valgrind 检查覆盖 1024–4096 位；它不支持 AVX-512，IFMA 内核改用单步跟踪验证：不同输入（含进位极端值）执行的指令序列逐条相同。私钥运算后会用公钥回验，防止故障泄露素因子（已计入 sign 数字）。
- RSA 密钥生成中的素数搜索（试除、候选递增）仍是变时的，每把密钥只发生一次。
- AES / SM4 / GHASH 的**软件**实现使用查表，有时序泄露；有硬件指令时不走这条路径（SM4 单块/CBC 除外）。
- X25519 与 Ed25519 签名的标量乘为常数时间。椭圆曲线模逆（64 位平台）使用常数时间 safegcd。
