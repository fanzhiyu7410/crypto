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

设备单测：103 通过 / 0 失败 / 15 跳过（跳过项依赖本机 `openssl` 命令行）。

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
| RSA-2048 | keygen | 5.6 | armv8-mont | 8.3 | 4.0 | 2.08× |
| RSA-2048 | sign | 281 | armv8-mont | 342 | 317 | 1.08× |
| RSA-2048 | verify | 9336 | armv8-mont | 11729 | 10901 | 1.08× |
| RSA-3072 | keygen | 1.6 | armv8-mont | 1.3 | 1.5 | **0.87×** |
| RSA-3072 | sign | 86.6 | armv8-mont | 112 | 101 | 1.11× |
| RSA-3072 | verify | 4561 | armv8-mont | 5479 | 4980 | 1.10× |
| RSA-4096 | keygen | 0.4 | armv8-mont | 0.4 | 0.4 | 1.00× |
| RSA-4096 | sign | 37.0 | armv8-mont | 48.7 | 44.8 | 1.09× |
| RSA-4096 | verify | 2721 | armv8-mont | 3065 | 2823 | 1.09× |
| ECDSA P-256 | keygen | 38801 | armv8-mont | 38408 | 20037 | 1.92× |
| ECDSA P-256 | sign | 32778 | armv8-mont | 33213 | 14048 | 2.36× |
| ECDSA P-256 | verify | 18190 | armv8-mont | 17852 | 4793 | 3.72× |
| ECDSA P-384 | keygen | 5104 | armv8-mont | 5138 | 460 | 11× |
| ECDSA P-384 | sign | 3596 | armv8-mont | 3467 | 439 | 7.89× |
| ECDSA P-384 | verify | 2226 | armv8-mont | 2188 | 554 | 3.95× |
| ECDSA P-521 | keygen | 1566 | armv8-mont | 1489 | 170 | 8.78× |
| ECDSA P-521 | sign | 1080 | armv8-mont | 1070 | 163 | 6.56× |
| ECDSA P-521 | verify | 640 | armv8-mont | 654 | 222 | 2.95× |
| SM2 sign | keygen | 37127 | armv8-mont | 36985 | 8187 | 4.52× |
| SM2 sign | sign | 35908 | armv8-mont | 35872 | 5058 | 7.09× |
| SM2 sign | verify | 17604 | armv8-mont | 18124 | 2471 | 7.33× |
| Ed25519 | keygen | 17533 | armv8-mont | 18084 | 12128 | 1.49× |
| Ed25519 | sign | 15713 | armv8-mont | 16347 | 12590 | 1.30× |
| Ed25519 | verify | 5498 | armv8-mont | 5612 | 4178 | 1.34× |
| ECDH P-256 | keygen | 38773 | armv8-mont | 38286 | 20035 | 1.91× |
| ECDH P-256 | agree | 15570 | armv8-mont | 15751 | 2919 | 5.40× |
| ECDH P-384 | keygen | 5174 | armv8-mont | 5132 | 443 | 12× |
| ECDH P-384 | agree | 1856 | armv8-mont | 1942 | 233 | 8.35× |
| ECDH P-521 | keygen | 1567 | armv8-mont | 1509 | 174 | 8.65× |
| ECDH P-521 | agree | 547 | armv8-mont | 540 | 87.5 | 6.17× |
| X25519 | keygen | 18293 | armv8-mont | 18047 | 12300 | 1.47× |
| X25519 | agree | 4077 | armv8-mont | 3907 | 2975 | 1.31× |
| SM2 key exchange KAP | exchange | 6688 | armv8-mont | 6763 | — | — |
| SM2 encrypt | encrypt | 5279 | armv8-mont | 5057 | 2576 | 1.96× |
| SM2 encrypt | decrypt | 5877 | armv8-mont | 5891 | 3793 | 1.55× |

## 说明

- 仍落后的有 AES-GCM、AES-128-ECB 和 SHA3-256。A75 每拍大约只能完成一条 128 位 NEON 运算，AESE 与 PMULL 抢同一资源，两者不能真正并行。原因与后续计划见 [`优化方案android.md`](优化方案android.md)。
- P-256 / SM2 的 software 与加速两列都走 aarch64 汇编域乘，因此数字相同。
- RSA keygen 样本只有个位数，方差很大。
- 带 SHA512 / SHA3 / EOR3 的内核在本机不会被调用，其性能见 [`基准测试macOS.md`](基准测试macOS.md)。

## 安全性说明

- **ECC / SM2 / ECDH 的私钥标量乘不是常数时间**：查表下标和窗口取值依赖秘密标量，存在缓存时序侧信道；OpenSSL 的对应实现是常数时间的。上表中这几项的领先有一部分来自这一差异，不应视为同等安全条件下的对比。
- RSA 私钥模幂的窗口查表同样依赖秘密指数。私钥运算后会用公钥回验，防止故障泄露素因子（已计入 sign 数字）。
- AES / SM4 / GHASH 的**软件**实现使用查表，有时序泄露；有硬件指令时不走这条路径（SM4 单块/CBC 除外）。
- X25519 与 Ed25519 签名的标量乘为常数时间。椭圆曲线模逆（64 位平台）使用常数时间 safegcd；RSA 计算 `qinv` 时仍用变时的二进制扩展欧几里得。
