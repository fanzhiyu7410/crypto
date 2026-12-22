# 基准测试（macOS / Apple Silicon）

**cryptolib** 与 **OpenSSL** 在同一台机器、同一次运行中的对照。本项目没有 Mac 实机，数据来自 GitHub Actions 托管机。

> **只看比值，不要看绝对值。** 托管机是虚拟机，与他人共享宿主，同一项目轮间波动可达 30% 以上，
> 0.85×–1.15× 之间都应视为持平。绝对值也明显低于实机。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-22 |
| 机器 | GitHub Actions `macos-latest`，Apple M1（Virtual），3 核 |
| 指令集 | AES / PMULL / SHA1 / SHA2 / SHA512 / SHA3 |
| OS / 编译器 | macOS 26.7.3 / Apple clang 21，Release |
| OpenSSL | 3.5.10（Homebrew） |
| 口径 | bulk = 16 MiB，min_sec = 1.0，与 OpenSSL 交替各跑三轮取中位数 |
| 原始数据 | 对称：[bench 工作流 51028189085](https://github.com/fanzhiyu7410/crypto/actions/runs/51028189085)；非对称：[51040093190](https://github.com/fanzhiyu7410/crypto/actions/runs/51040093190)；RSA：[51066682070](https://github.com/fanzhiyu7410/crypto/actions/runs/51066682070)（附件会过期）。M1 的 RSA 行与其他非对称行来自不同的虚拟机，这次的机器更快（OpenSSL 的 RSA-2048 签名由 954 升到 1855），绝对值不能跨行或与旧版本比较，只看同一行的比值 |

单测：113 通过 / 0 失败 / 0 跳过。复现方法与优化思路见 [`优化方案macOS.md`](优化方案macOS.md)。

## 结果

比值 = cryptolib / OpenSSL；**加粗**表示低于 0.97×。ECDH / X25519 的 agree 为双向各一次计 1 op。

### 摘要 / 对称（MiB/s）

| 项目 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | ---: | --- | ---: | ---: | ---: |
| SHA-256 | 221 | ARMv8-SHA2 | 1783 | 1821 | 0.98× |
| SHA-384 | 407 | ARMv8-SHA512 | 1035 | 941 | 1.10× |
| SHA-512 | 374 | ARMv8-SHA512 | 1052 | 985 | 1.07× |
| SHA3-256 | 380 | ARMv8-SHA3 | 495 | 567 | **0.87×** |
| SM3 | 275 | software | 275 | 207 | 1.33× |
| HMAC-SHA256 | 278 | ARMv8-SHA2 | 1949 | 1681 | 1.16× |
| AES-128-ECB | 299 | ARMv8-AES | 10141 | 8523 | 1.19× |
| AES-128-CBC | 199 | ARMv8-AES | 1216 | 1215 | 1.00× |
| AES-128-CTR | 243 | ARMv8-AES | 9977 | 7930 | 1.26× |
| AES-128-GCM | 192 | ARMv8-AES+PMULL | 5740 | 5034 | 1.14× |
| AES-192-CTR | 217 | ARMv8-AES | 7979 | 6591 | 1.21× |
| AES-192-GCM | 173 | ARMv8-AES+PMULL | 5827 | 4986 | 1.17× |
| AES-256-CTR | 168 | ARMv8-AES | 5487 | 6059 | **0.91×** |
| AES-256-GCM | 122 | ARMv8-AES+PMULL | 3845 | 4711 | **0.82×** |
| SM4-CBC | 44.6 | neon-aes | 91.3 | 74.3 | 1.23× |
| SM4-CTR | 53.5 | neon-aes | 450 | 83.4 | 5.39× |
| SM4-GCM | 43.9 | neon-aes | 380 | 97.6 | 3.90× |

### 非对称（ops/s）

| 项目 | 指标 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| RSA-2048 | keygen | 23.4 | armv8-mont | 28.7 | 26.1 | 1.10× |
| RSA-2048 | sign | 1390 | armv8-mont | 2120 | 1855 | 1.14× |
| RSA-2048 | verify | 44453 | armv8-mont | 77340 | 64344 | 1.20× |
| RSA-3072 | keygen | 5.5 | armv8-mont | 8.8 | 5.1 | 1.73× |
| RSA-3072 | sign | 440 | armv8-mont | 678 | 572 | 1.18× |
| RSA-3072 | verify | 17634 | armv8-mont | 36142 | 29740 | 1.22× |
| RSA-4096 | keygen | 2.0 | armv8-mont | 2.0 | 2.7 | **0.74×** |
| RSA-4096 | sign | 181 | armv8-mont | 308 | 284 | 1.08× |
| RSA-4096 | verify | 9690 | armv8-mont | 20437 | 18914 | 1.08× |
| ECDSA P-256 | keygen | 80246 | armv8-mont | 77333 | 47398 | 1.63× |
| ECDSA P-256 | sign | 64591 | armv8-mont | 63492 | 33790 | 1.88× |
| ECDSA P-256 | verify | 47597 | armv8-mont | 49825 | 13724 | 3.63× |
| ECDSA P-384 | keygen | 13024 | armv8-mont | 15433 | 6792 | 2.27× |
| ECDSA P-384 | sign | 8722 | armv8-mont | 11058 | 5292 | 2.09× |
| ECDSA P-384 | verify | 6589 | armv8-mont | 7148 | 2599 | 2.75× |
| ECDSA P-521 | keygen | 3701 | armv8-mont | 4624 | 6856 | **0.67×** |
| ECDSA P-521 | sign | 3329 | armv8-mont | 3457 | 2776 | 1.24× |
| ECDSA P-521 | verify | 2361 | armv8-mont | 2091 | 1740 | 1.20× |
| SM2 sign | keygen | 68304 | armv8-mont | 69548 | 11815 | 5.89× |
| SM2 sign | sign | 68478 | armv8-mont | 60769 | 8888 | 6.84× |
| SM2 sign | verify | 45310 | armv8-mont | 42889 | 5084 | 8.44× |
| Ed25519 | keygen | 67113 | armv8-mont | 69482 | 25381 | 2.74× |
| Ed25519 | sign | 54524 | armv8-mont | 52824 | 23487 | 2.25× |
| Ed25519 | verify | 24094 | armv8-mont | 21352 | 7982 | 2.68× |
| ECDH P-256 | keygen | 82720 | armv8-mont | 74618 | 48347 | 1.54× |
| ECDH P-256 | agree | 34335 | armv8-mont | 32593 | 8982 | 3.63× |
| ECDH P-384 | keygen | 13558 | armv8-mont | 14361 | 8138 | 1.76× |
| ECDH P-384 | agree | 4799 | armv8-mont | 5026 | 1782 | 2.82× |
| ECDH P-521 | keygen | 4291 | armv8-mont | 4831 | 5913 | **0.82×** |
| ECDH P-521 | agree | 1638 | armv8-mont | 1773 | 1570 | 1.13× |
| X25519 | keygen | 65498 | armv8-mont | 58229 | 23197 | 2.51× |
| X25519 | agree | 11841 | armv8-mont | 11544 | 11361 | 1.02× |
| SM2 key exchange KAP | exchange | 13596 | armv8-mont | 13050 | — | — |
| SM2 encrypt | encrypt | 12318 | armv8-mont | 11528 | 4616 | 2.50× |
| SM2 encrypt | decrypt | 14072 | armv8-mont | 14304 | 8024 | 1.78× |

## 说明

- AES-256-GCM、AES-256-CTR 本次偏低，但同日前一次运行分别为 1.05× 和 1.08×，属于托管机波动。
- 私钥运算改成常数时间后，N2 上 P-521 的密钥生成和签名落后于 OpenSSL（0.70× / 0.90×），P-256 签名由 2.30× 降到 1.64×。
- SHA3-256 当日由 0.55× 提高到 0.87×（改用 RAX1/XAR/BCAX 指令），仍落后。
- RSA 行来自稍后的同一次重测：M1 这次虚拟机更快，RSA-2048 签名比值由 1.85× 变为 1.14×，其中 OpenSSL 由 954 升到 1855，不能据此判断常数时间改动的开销。
- 此前在 Apple M4 实机上的数据（2026-12-18）对应旧代码，已移除，可在 git 历史中查看。当前代码没有在 M4 上测过。

## 附：Neoverse N2（Linux arm64）

同一工作流的另一台托管机 `ubuntu-24.04-arm`，OpenSSL 为系统自带的 3.0.13，版本较旧，非对称比值仅供参考。单测 113 通过 / 0 失败。

#### 摘要 / 对称（MiB/s）

| 项目 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | ---: | --- | ---: | ---: | ---: |
| SHA-256 | 354 | ARMv8-SHA2 | 2065 | 2064 | 1.00× |
| SHA-384 | 552 | ARMv8-SHA512 | 1189 | 1264 | **0.94×** |
| SHA-512 | 552 | ARMv8-SHA512 | 1189 | 1264 | **0.94×** |
| SHA3-256 | 544 | software | 544 | 528 | 1.03× |
| SM3 | 364 | software | 364 | 366 | 1.00× |
| HMAC-SHA256 | 354 | ARMv8-SHA2 | 2066 | 2064 | 1.00× |
| AES-128-ECB | 339 | ARMv8-AES | 8494 | 7640 | 1.11× |
| AES-128-CBC | 276 | ARMv8-AES | 2546 | 2527 | 1.01× |
| AES-128-CTR | 310 | ARMv8-AES | 5863 | 6302 | **0.93×** |
| AES-128-GCM | 179 | ARMv8-AES+PMULL | 3969 | 3286 | 1.21× |
| AES-192-CTR | 265 | ARMv8-AES | 5475 | 5518 | 0.99× |
| AES-192-GCM | 163 | ARMv8-AES+PMULL | 3716 | 3023 | 1.23× |
| AES-256-CTR | 232 | ARMv8-AES | 4540 | 4945 | **0.92×** |
| AES-256-GCM | 150 | ARMv8-AES+PMULL | 3451 | 2934 | 1.18× |
| SM4-CBC | 97.1 | neon-aes | 125 | 117 | 1.07× |
| SM4-CTR | 108 | neon-aes | 421 | 116 | 3.64× |
| SM4-GCM | 86.4 | neon-aes | 402 | — | — |

#### 非对称（ops/s）

| 项目 | 指标 | software | 加速路径 | cryptolib | OpenSSL | 比值 |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| RSA-2048 | keygen | 14.9 | armv8-mont | 24.7 | 4.2 | 5.88× |
| RSA-2048 | sign | 874 | armv8-mont | 1549 | 1294 | 1.20× |
| RSA-2048 | verify | 26504 | armv8-mont | 54420 | 43970 | 1.24× |
| RSA-3072 | keygen | 3.9 | armv8-mont | 6.2 | 1.8 | 3.44× |
| RSA-3072 | sign | 240 | armv8-mont | 492 | 440 | 1.12× |
| RSA-3072 | verify | 10787 | armv8-mont | 23600 | 22175 | 1.06× |
| RSA-4096 | keygen | 1.0 | armv8-mont | 2.7 | 0.5 | 5.40× |
| RSA-4096 | sign | 101 | armv8-mont | 216 | 199 | 1.09× |
| RSA-4096 | verify | 5789 | armv8-mont | 13481 | 13168 | 1.02× |
| ECDSA P-256 | keygen | 82269 | armv8-mont | 82204 | 36740 | 2.24× |
| ECDSA P-256 | sign | 68269 | armv8-mont | 68972 | 42082 | 1.64× |
| ECDSA P-256 | verify | 53095 | armv8-mont | 53264 | 15183 | 3.51× |
| ECDSA P-384 | keygen | 14926 | armv8-mont | 14930 | 1237 | 12× |
| ECDSA P-384 | sign | 10945 | armv8-mont | 10959 | 1196 | 9.16× |
| ECDSA P-384 | verify | 7229 | armv8-mont | 7303 | 1429 | 5.11× |
| ECDSA P-521 | keygen | 4361 | armv8-mont | 4362 | 6220 | **0.70×** |
| ECDSA P-521 | sign | 3185 | armv8-mont | 3185 | 3522 | **0.90×** |
| ECDSA P-521 | verify | 2093 | armv8-mont | 2151 | 1946 | 1.11× |
| SM2 sign | keygen | 70570 | armv8-mont | 70588 | 3487 | 20× |
| SM2 sign | sign | 67310 | armv8-mont | 67317 | 3497 | 19× |
| SM2 sign | verify | 46213 | armv8-mont | 46206 | 3642 | 13× |
| Ed25519 | keygen | 62638 | armv8-mont | 63068 | 26880 | 2.35× |
| Ed25519 | sign | 52983 | armv8-mont | 53954 | 28197 | 1.91× |
| Ed25519 | verify | 22782 | armv8-mont | 22987 | 11933 | 1.93× |
| ECDH P-256 | keygen | 82178 | armv8-mont | 82179 | 36984 | 2.22× |
| ECDH P-256 | agree | 36220 | armv8-mont | 36212 | 4992 | 7.25× |
| ECDH P-384 | keygen | 14929 | armv8-mont | 14929 | 1237 | 12× |
| ECDH P-384 | agree | 5511 | armv8-mont | 5512 | 388 | 14× |
| ECDH P-521 | keygen | 4361 | armv8-mont | 4360 | 6224 | **0.70×** |
| ECDH P-521 | agree | 1696 | armv8-mont | 1696 | 860 | 1.97× |
| X25519 | keygen | 63613 | armv8-mont | 63610 | 27376 | 2.32× |
| X25519 | agree | 11304 | armv8-mont | 11304 | 11484 | 0.98× |
| SM2 key exchange KAP | exchange | 14143 | armv8-mont | 14144 | — | — |
| SM2 encrypt | encrypt | 11958 | armv8-mont | 11955 | 1867 | 6.40× |
| SM2 encrypt | decrypt | 14290 | armv8-mont | 14289 | 3698 | 3.86× |

## 安全性说明

- ECDSA、ECDH、SM2（签名、加解密、密钥交换）和密钥生成中，涉及私钥与 nonce 的运算是常数时间的：窗口数固定、取表时扫描整行、模加减无分支。CI 用 valgrind 检查 Linux 上生成的机器码，x86-64 与 arm64、gcc 与 clang 都没有发现依赖秘密的分支或下标；Windows、Android 和 macOS 的产物源码相同，但没有单独检查。
- 验签只处理公开数据，仍用更快的变时算法。
- 剩余的已知泄露：标量最高 32 位全为零时会少处理一个肢，概率 2^-32；这项检查不覆盖功耗、电磁和故障攻击。
- RSA 签名、解密，以及导入密钥时推导 `dp`/`dq`/`qinv`，同样是常数时间的：固定窗口、取表扫描整张表、指数按模数整宽处理，CRT 约减与重组不对秘密分支。valgrind 检查覆盖 1024–4096 位；它不支持 AVX-512，IFMA 内核改用单步跟踪验证：不同输入（含进位极端值）执行的指令序列逐条相同。私钥运算后会用公钥回验，防止故障泄露素因子（已计入 sign 数字）。
- RSA 密钥生成中的素数搜索（试除、候选递增）仍是变时的，每把密钥只发生一次。
- AES / SM4 / GHASH 的**软件**实现使用查表，有时序泄露；有硬件指令时不走这条路径（SM4 单块/CBC 除外）。
- X25519 与 Ed25519 签名的标量乘为常数时间。椭圆曲线模逆（64 位平台）使用常数时间 safegcd。
