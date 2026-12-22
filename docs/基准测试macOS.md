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
| 原始数据 | [bench 工作流 51028189085](https://github.com/fanzhiyu7410/crypto/actions/runs/51028189085)（附件会过期） |

单测：103 通过 / 0 失败 / 0 跳过。复现方法与优化思路见 [`优化方案macOS.md`](优化方案macOS.md)。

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
| RSA-2048 | keygen | 14.3 | armv8-mont | 21.8 | 15.0 | 1.45× |
| RSA-2048 | sign | 849 | armv8-mont | 1516 | 1256 | 1.21× |
| RSA-2048 | verify | 27622 | armv8-mont | 50566 | 43142 | 1.17× |
| RSA-3072 | keygen | 4.1 | armv8-mont | 6.5 | 4.8 | 1.35× |
| RSA-3072 | sign | 360 | armv8-mont | 513 | 480 | 1.07× |
| RSA-3072 | verify | 11574 | armv8-mont | 23592 | 19284 | 1.22× |
| RSA-4096 | keygen | 1.5 | armv8-mont | 1.7 | 2.9 | **0.59×** |
| RSA-4096 | sign | 140 | armv8-mont | 209 | 170 | 1.23× |
| RSA-4096 | verify | 6068 | armv8-mont | 16545 | 11438 | 1.45× |
| ECDSA P-256 | keygen | 100149 | armv8-mont | 86325 | 48161 | 1.79× |
| ECDSA P-256 | sign | 71592 | armv8-mont | 78346 | 31358 | 2.50× |
| ECDSA P-256 | verify | 37293 | armv8-mont | 50177 | 11350 | 4.42× |
| ECDSA P-384 | keygen | 18549 | armv8-mont | 17538 | 5809 | 3.02× |
| ECDSA P-384 | sign | 11015 | armv8-mont | 12088 | 4698 | 2.57× |
| ECDSA P-384 | verify | 7940 | armv8-mont | 7945 | 2059 | 3.86× |
| ECDSA P-521 | keygen | 5756 | armv8-mont | 6380 | 5304 | 1.20× |
| ECDSA P-521 | sign | 4011 | armv8-mont | 4199 | 2945 | 1.43× |
| ECDSA P-521 | verify | 2642 | armv8-mont | 2724 | 1660 | 1.64× |
| SM2 sign | keygen | 96085 | armv8-mont | 96425 | 10902 | 8.85× |
| SM2 sign | sign | 89472 | armv8-mont | 82749 | 7306 | 11× |
| SM2 sign | verify | 44292 | armv8-mont | 41472 | 4337 | 9.56× |
| Ed25519 | keygen | 65536 | armv8-mont | 68308 | 21061 | 3.24× |
| Ed25519 | sign | 49278 | armv8-mont | 51547 | 21027 | 2.45× |
| Ed25519 | verify | 23981 | armv8-mont | 22885 | 7669 | 2.98× |
| ECDH P-256 | keygen | 102548 | armv8-mont | 103478 | 51504 | 2.01× |
| ECDH P-256 | agree | 42187 | armv8-mont | 43090 | 7222 | 5.97× |
| ECDH P-384 | keygen | 14512 | armv8-mont | 17862 | 6150 | 2.90× |
| ECDH P-384 | agree | 6256 | armv8-mont | 6671 | 1366 | 4.89× |
| ECDH P-521 | keygen | 6386 | armv8-mont | 5330 | 5423 | 0.98× |
| ECDH P-521 | agree | 2322 | armv8-mont | 2094 | 1353 | 1.55× |
| X25519 | keygen | 64330 | armv8-mont | 63243 | 20851 | 3.03× |
| X25519 | agree | 12535 | armv8-mont | 11844 | 10118 | 1.17× |
| SM2 key exchange KAP | exchange | 16781 | armv8-mont | 16831 | — | — |
| SM2 encrypt | encrypt | 12680 | armv8-mont | 9892 | 3752 | 2.64× |
| SM2 encrypt | decrypt | 12428 | armv8-mont | 12274 | 7336 | 1.67× |

## 说明

- AES-256-GCM、AES-256-CTR 本次偏低，但同日前一次运行分别为 1.05× 和 1.08×，属于托管机波动。
- SHA3-256 当日由 0.55× 提高到 0.87×（改用 RAX1/XAR/BCAX 指令），仍落后。
- 此前在 Apple M4 实机上的数据（2026-12-18）对应旧代码，已移除，可在 git 历史中查看。当前代码没有在 M4 上测过。

## 附：Neoverse N2（Linux arm64）

同一工作流的另一台托管机 `ubuntu-24.04-arm`，OpenSSL 为系统自带的 3.0.13，版本较旧，非对称比值仅供参考。单测 103 通过 / 0 失败。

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
| RSA-2048 | keygen | 13.7 | armv8-mont | 23.9 | 5.5 | 4.35× |
| RSA-2048 | sign | 884 | armv8-mont | 1673 | 1294 | 1.29× |
| RSA-2048 | verify | 26456 | armv8-mont | 54727 | 43947 | 1.25× |
| RSA-3072 | keygen | 4.1 | armv8-mont | 7.3 | 1.6 | 4.56× |
| RSA-3072 | sign | 265 | armv8-mont | 537 | 440 | 1.22× |
| RSA-3072 | verify | 15024 | armv8-mont | 25591 | 22168 | 1.15× |
| RSA-4096 | keygen | 1.3 | armv8-mont | 2.1 | 0.6 | 3.50× |
| RSA-4096 | sign | 107 | armv8-mont | 235 | 199 | 1.18× |
| RSA-4096 | verify | 8519 | armv8-mont | 14580 | 13156 | 1.11× |
| ECDSA P-256 | keygen | 125151 | armv8-mont | 125186 | 36883 | 3.39× |
| ECDSA P-256 | sign | 95636 | armv8-mont | 96923 | 42166 | 2.30× |
| ECDSA P-256 | verify | 53836 | armv8-mont | 54146 | 15183 | 3.57× |
| ECDSA P-384 | keygen | 18835 | armv8-mont | 18830 | 1238 | 15× |
| ECDSA P-384 | sign | 13069 | armv8-mont | 13091 | 1197 | 11× |
| ECDSA P-384 | verify | 7926 | armv8-mont | 7861 | 1426 | 5.51× |
| ECDSA P-521 | keygen | 5482 | armv8-mont | 5470 | 6231 | **0.88×** |
| ECDSA P-521 | sign | 3769 | armv8-mont | 3770 | 3530 | 1.07× |
| ECDSA P-521 | verify | 2237 | armv8-mont | 2245 | 1946 | 1.15× |
| SM2 sign | keygen | 105894 | armv8-mont | 105905 | 3494 | 30× |
| SM2 sign | sign | 98895 | armv8-mont | 98904 | 3501 | 28× |
| SM2 sign | verify | 46353 | armv8-mont | 46436 | 3646 | 13× |
| Ed25519 | keygen | 62558 | armv8-mont | 62964 | 26905 | 2.34× |
| Ed25519 | sign | 52933 | armv8-mont | 53932 | 28212 | 1.91× |
| Ed25519 | verify | 22708 | armv8-mont | 22785 | 11790 | 1.93× |
| ECDH P-256 | keygen | 125178 | armv8-mont | 125177 | 36984 | 3.38× |
| ECDH P-256 | agree | 46826 | armv8-mont | 46831 | 4993 | 9.38× |
| ECDH P-384 | keygen | 18821 | armv8-mont | 18832 | 1237 | 15× |
| ECDH P-384 | agree | 6589 | armv8-mont | 6584 | 388 | 17× |
| ECDH P-521 | keygen | 5485 | armv8-mont | 5477 | 6235 | **0.88×** |
| ECDH P-521 | agree | 1889 | armv8-mont | 1893 | 860 | 2.20× |
| X25519 | keygen | 63436 | armv8-mont | 63444 | 27398 | 2.32× |
| X25519 | agree | 11304 | armv8-mont | 11302 | 11487 | 0.98× |
| SM2 key exchange KAP | exchange | 17019 | armv8-mont | 16968 | — | — |
| SM2 encrypt | encrypt | 13105 | armv8-mont | 13102 | 1867 | 7.02× |
| SM2 encrypt | decrypt | 14834 | armv8-mont | 14908 | 3698 | 4.03× |

## 安全性说明

- **ECC / SM2 / ECDH 的私钥标量乘不是常数时间**：查表下标和窗口取值依赖秘密标量，存在缓存时序侧信道；OpenSSL 的对应实现是常数时间的。上表中这几项的领先有一部分来自这一差异，不应视为同等安全条件下的对比。
- RSA 私钥模幂的窗口查表同样依赖秘密指数。私钥运算后会用公钥回验，防止故障泄露素因子（已计入 sign 数字）。
- AES / SM4 / GHASH 的**软件**实现使用查表，有时序泄露；有硬件指令时不走这条路径（SM4 单块/CBC 除外）。
- X25519 与 Ed25519 签名的标量乘为常数时间。椭圆曲线模逆（64 位平台）使用常数时间 safegcd；RSA 计算 `qinv` 时仍用变时的二进制扩展欧几里得。
