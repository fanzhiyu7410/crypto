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

单测：103 通过 / 0 失败。优化思路见 [`优化方案windows.md`](优化方案windows.md)；表格由 `tools/bench_table.py` 生成。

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
| RSA-2048 | keygen | 18.6 | AVX512-IFMA | 21.8 | 24.9 | **0.88×** |
| RSA-2048 | sign | 1082 | AVX512-IFMA | 3866 | 3995 | **0.97×** |
| RSA-2048 | verify | 31602 | AVX512-IFMA | 91916 | 58621 | 1.57× |
| RSA-3072 | keygen | 4.7 | AVX512-IFMA | 8.2 | 7.7 | 1.06× |
| RSA-3072 | sign | 333 | AVX512-IFMA | 1497 | 1442 | 1.04× |
| RSA-3072 | verify | 14365 | AVX512-IFMA | 36057 | 30136 | 1.20× |
| RSA-4096 | keygen | 1.3 | AVX512-IFMA | 4.0 | 2.7 | 1.48× |
| RSA-4096 | sign | 136 | AVX512-IFMA | 704 | 727 | **0.97×** |
| RSA-4096 | verify | 7850 | AVX512-IFMA | 29840 | 18019 | 1.66× |
| ECDSA P-256 | keygen | 52434 | AVX512-IFMA | 146806 | 55280 | 2.66× |
| ECDSA P-256 | sign | 49266 | AVX512-IFMA | 113192 | 45075 | 2.51× |
| ECDSA P-256 | verify | 19946 | AVX512-IFMA | 61454 | 17141 | 3.59× |
| ECDSA P-384 | keygen | 15495 | AVX512-IFMA | 15418 | 1384 | 11× |
| ECDSA P-384 | sign | 11007 | AVX512-IFMA | 11222 | 1353 | 8.30× |
| ECDSA P-384 | verify | 6720 | AVX512-IFMA | 6353 | 1622 | 3.92× |
| ECDSA P-521 | keygen | 5618 | AVX512-IFMA | 5940 | 604 | 9.84× |
| ECDSA P-521 | sign | 4052 | AVX512-IFMA | 4028 | 559 | 7.20× |
| ECDSA P-521 | verify | 2358 | AVX512-IFMA | 2450 | 729 | 3.36× |
| SM2 sign | keygen | 65823 | AVX512-IFMA | 136744 | 3028 | 45× |
| SM2 sign | sign | 59998 | AVX512-IFMA | 118412 | 3046 | 39× |
| SM2 sign | verify | 25186 | AVX512-IFMA | 60431 | 3497 | 17× |
| Ed25519 | keygen | 76761 | AVX512-IFMA | 74289 | 31285 | 2.37× |
| Ed25519 | sign | 62736 | AVX512-IFMA | 63154 | 32231 | 1.96× |
| Ed25519 | verify | 26656 | AVX512-IFMA | 27549 | 11242 | 2.45× |
| ECDH P-256 | keygen | 51576 | AVX512-IFMA | 142845 | 58409 | 2.45× |
| ECDH P-256 | agree | 16435 | AVX512-IFMA | 52317 | 10840 | 4.83× |
| ECDH P-384 | keygen | 16259 | AVX512-IFMA | 15778 | 1312 | 12× |
| ECDH P-384 | agree | 5610 | AVX512-IFMA | 5341 | 690 | 7.75× |
| ECDH P-521 | keygen | 5777 | AVX512-IFMA | 5912 | 598 | 9.88× |
| ECDH P-521 | agree | 1941 | AVX512-IFMA | 2042 | 296 | 6.90× |
| X25519 | keygen | 77670 | AVX512-IFMA | 77726 | 33809 | 2.30× |
| X25519 | agree | 13838 | AVX512-IFMA | 19082 | 17977 | 1.06× |
| SM2 key exchange KAP | exchange | 9441 | AVX512-IFMA | 22149 | — | — |
| SM2 encrypt | encrypt | 7518 | AVX512-IFMA | 18690 | 1657 | 11× |
| SM2 encrypt | decrypt | 8477 | AVX512-IFMA | 21529 | 3266 | 6.59× |

## 读数注意

- 两个程序先后运行，睿频和后台负载会带来约 ±10% 波动。AES 的 ECB/CTR/GCM 在 16 MiB 下受内存带宽限制，后台有负载时可从 11 GiB/s 掉到 8 GiB/s，单轮偏低请用 `-Only` 复测。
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
| RSA | AVX-512 IFMA，CRT 双流 |
| P-256 / SM2 | Montgomery（MULX/ADX）+ 固定基表，safegcd 求逆 |
| X25519 | 4×64 位 MULX/ADX 阶梯，互不依赖的乘法相邻排布 |

## 安全性说明

- **ECC / SM2 / ECDH 的私钥标量乘不是常数时间**：查表下标和窗口取值依赖秘密标量，存在缓存时序侧信道；OpenSSL 的对应实现是常数时间的。上表中这几项的领先有一部分来自这一差异，不应视为同等安全条件下的对比。
- RSA 私钥模幂的窗口查表同样依赖秘密指数。私钥运算后会用公钥回验，防止故障泄露素因子（已计入 sign 数字）。
- AES / SM4 / GHASH 的**软件**实现使用查表，有时序泄露；有硬件指令时不走这条路径（SM4 单块/CBC 除外）。
- X25519 与 Ed25519 签名的标量乘为常数时间。椭圆曲线模逆（64 位平台）使用常数时间 safegcd；RSA 计算 `qinv` 时仍用变时的二进制扩展欧几里得。
