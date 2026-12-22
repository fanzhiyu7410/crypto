# 基准测试（Android / arm64）

**cryptolib** 与 **OpenSSL** 在同一台真机、同一个大核上的对照。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-22 |
| 设备 | Pixel 3 XL，sdm845（4×A75 + 4×A55），Android 12 |
| 指令集 | AES / PMULL / SHA1 / SHA2；**没有** SHA512 / SHA3 / SM3 / SM4 |
| 编译器 | NDK 30（clang），`android-28`，Release |
| OpenSSL | 3.5.9，交叉编译静态库，启用汇编 |
| 口径 | bulk = 16 MiB，min_sec = 1.0，`-Pin` 绑大核，与 OpenSSL 交替各跑三轮取中位数 |

```powershell
.\tools\android_build.ps1 -OpenSSL
.\tools\adb_bench.ps1 -TestsOnly
.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 1 -Pin
```

设备单测：113 通过 / 0 失败 / 15 跳过（跳过项依赖本机 `openssl` 命令行）。

## 结果

比值 = cryptolib / OpenSSL；**加粗**表示低于 0.97×。ECDH / X25519 的 agree 为双向各一次计 1 op。

### 摘要 / 对称（MiB/s）

| 项目 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | ---: | --- | ---: | ---: | ---: |
| SHA-256 | 138 | ARMv8-SHA2 | 1307 | 1330 | 0.98× |
| SHA-384 | 210 | arm64-asm | 271 | 239 | 1.13× |
| SHA-512 | 216 | arm64-asm | 271 | 238 | 1.14× |
| SHA3-256 | 211 | software | 211 | 221 | **0.96×** |
| SM3 | 151 | software | 151 | 150 | 1.00× |
| HMAC-SHA256 | 139 | ARMv8-SHA2 | 1326 | 1330 | 1.00× |
| AES-128-ECB | 181 | ARMv8-AES | 3384 | 3695 | **0.92×** |
| AES-128-CBC | 174 | ARMv8-AES | 1823 | 1760 | 1.04× |
| AES-128-CTR | 160 | ARMv8-AES | 3153 | 3241 | 0.97× |
| AES-128-GCM | 92.3 | ARMv8-AES+PMULL | 2236 | 2439 | **0.92×** |
| AES-192-CTR | 140 | ARMv8-AES | 2801 | 2820 | 0.99× |
| AES-192-GCM | 84.5 | ARMv8-AES+PMULL | 2024 | 2126 | **0.95×** |
| AES-256-CTR | 123 | ARMv8-AES | 2489 | 2434 | 1.02× |
| AES-256-GCM | 77.7 | ARMv8-AES+PMULL | 1763 | 1906 | **0.92×** |
| SM4-CBC | 60.9 | neon-aes | 100 | 94.8 | 1.06× |
| SM4-CTR | 60.4 | neon-aes | 171 | 90.9 | 1.88× |
| SM4-GCM | 48.4 | neon-aes | 174 | 93.3 | 1.87× |

### 非对称（ops/s）

| 项目 | 指标 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| RSA-2048 | keygen | 5.7 | armv8-mont | 6.0 | 5.4 | 1.11× |
| RSA-2048 | sign | 270 | armv8-mont | 339 | 313 | 1.08× |
| RSA-2048 | verify | 9115 | armv8-mont | 12091 | 10794 | 1.12× |
| RSA-3072 | keygen | 1.0 | armv8-mont | 1.5 | 1.2 | 1.25× |
| RSA-3072 | sign | 83.3 | armv8-mont | 104 | 98.5 | 1.05× |
| RSA-3072 | verify | 4736 | armv8-mont | 5409 | 4948 | 1.09× |
| RSA-4096 | keygen | 0.3 | armv8-mont | 0.7 | 0.3 | 2.33× |
| RSA-4096 | sign | 35.7 | armv8-mont | 45.7 | 42.9 | 1.07× |
| RSA-4096 | verify | 2747 | armv8-mont | 3080 | 2838 | 1.09× |
| ECDSA P-256 | keygen | 28870 | armv8-mont | 30317 | 20055 | 1.51× |
| ECDSA P-256 | sign | 26128 | armv8-mont | 25693 | 14152 | 1.82× |
| ECDSA P-256 | verify | 17985 | armv8-mont | 17569 | 4882 | 3.60× |
| ECDSA P-384 | keygen | 4528 | armv8-mont | 4394 | 452 | 9.71× |
| ECDSA P-384 | sign | 3277 | armv8-mont | 3131 | 440 | 7.12× |
| ECDSA P-384 | verify | 2123 | armv8-mont | 2175 | 548 | 3.96× |
| ECDSA P-521 | keygen | 1282 | armv8-mont | 1231 | 167 | 7.39× |
| ECDSA P-521 | sign | 928 | armv8-mont | 928 | 162 | 5.71× |
| ECDSA P-521 | verify | 543 | armv8-mont | 633 | 217 | 2.91× |
| SM2 sign | keygen | 29055 | armv8-mont | 28922 | 8144 | 3.55× |
| SM2 sign | sign | 27108 | armv8-mont | 28203 | 5043 | 5.59× |
| SM2 sign | verify | 17563 | armv8-mont | 18342 | 2475 | 7.41× |
| Ed25519 | keygen | 17536 | armv8-mont | 18063 | 12216 | 1.48× |
| Ed25519 | sign | 15644 | armv8-mont | 16307 | 12443 | 1.31× |
| Ed25519 | verify | 5648 | armv8-mont | 5421 | 4126 | 1.31× |
| ECDH P-256 | keygen | 28952 | armv8-mont | 30466 | 20124 | 1.51× |
| ECDH P-256 | agree | 12686 | armv8-mont | 12594 | 2922 | 4.31× |
| ECDH P-384 | keygen | 4367 | armv8-mont | 4521 | 440 | 10× |
| ECDH P-384 | agree | 1612 | armv8-mont | 1673 | 235 | 7.12× |
| ECDH P-521 | keygen | 1280 | armv8-mont | 1243 | 175 | 7.11× |
| ECDH P-521 | agree | 491 | armv8-mont | 498 | 87.2 | 5.72× |
| X25519 | keygen | 18199 | armv8-mont | 17716 | 12146 | 1.46× |
| X25519 | agree | 4074 | armv8-mont | 3942 | 3036 | 1.30× |
| SM2 key exchange KAP | exchange | 5621 | armv8-mont | 5630 | — | — |
| SM2 encrypt | encrypt | 4836 | armv8-mont | 4771 | 2578 | 1.85× |
| SM2 encrypt | decrypt | 5555 | armv8-mont | 5694 | 3793 | 1.50× |

## 说明

- 仍落后的有 AES-GCM、AES-128-ECB 和 SHA3-256。A75 每拍大约只能完成一条 128 位 NEON 运算，AESE 与 PMULL 抢同一资源，两者不能真正并行。原因与后续计划见 [`优化方案android.md`](优化方案android.md)。
- P-256 / SM2 的 software 与加速两列都走 aarch64 汇编域乘，因此数字相同。
- RSA keygen 样本只有个位数，方差很大。
- RSA 各行是私钥运算改成常数时间之后重测的，签名比改动前慢约 5%。
- 带 SHA512 / SHA3 / EOR3 的内核在本机不会被调用，其性能见 [`基准测试macOS.md`](基准测试macOS.md)。

## 安全性说明

- ECDSA、ECDH、SM2（签名、加解密、密钥交换）和密钥生成中，涉及私钥与 nonce 的运算是常数时间的：窗口数固定、取表时扫描整行、模加减无分支。CI 用 valgrind 检查 Linux 上生成的机器码，x86-64 与 arm64、gcc 与 clang 都没有发现依赖秘密的分支或下标；Windows、Android 和 macOS 的产物源码相同，但没有单独检查。
- 验签只处理公开数据，仍用更快的变时算法。
- 剩余的已知泄露：标量最高 32 位全为零时会少处理一个肢，概率 2^-32；这项检查不覆盖功耗、电磁和故障攻击。
- RSA 签名、解密，以及导入密钥时推导 `dp`/`dq`/`qinv`，同样是常数时间的：固定窗口、取表扫描整张表、指数按模数整宽处理，CRT 约减与重组不对秘密分支。valgrind 检查覆盖 1024–4096 位；它不支持 AVX-512，IFMA 内核改用单步跟踪验证：不同输入（含进位极端值）执行的指令序列逐条相同。私钥运算后会用公钥回验，防止故障泄露素因子（已计入 sign 数字）。
- RSA 密钥生成中的素数搜索（试除、候选递增）仍是变时的，每把密钥只发生一次。
- AES / SM4 / GHASH 的**软件**实现使用查表，有时序泄露；有硬件指令时不走这条路径（SM4 单块/CBC 除外）。
- X25519 与 Ed25519 签名的标量乘为常数时间。椭圆曲线模逆（64 位平台）使用常数时间 safegcd。
