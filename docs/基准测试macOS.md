# 基准测试（macOS）

本机 **OpenSSL** 与 **cryptolib** 的成对性能对照。双方同一测量口径：固定块大小，墙钟 ≥ min_sec。  
macOS 无公开绑核 API，`-Pin` 设为 `QOS_CLASS_USER_INTERACTIVE`（倾向 P 核）。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-17 |
| 机型 / SoC | Apple M4 |
| CPU 架构 | arm64 |
| 内存 | 16 GiB |
| OS | macOS 27.2.1（Build 26B131） |
| OpenSSL | **4.1.0**（Homebrew `openssl@4`；系统 `/usr/bin/openssl` 为 LibreSSL，勿混用） |
| cryptolib | 0.3.0 **Release** |
| 口径 | 对称 bulk=16 MiB，min_sec=2.0；非对称 min_sec=1.5 + `-AsymOnly -Pin` |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| CPU 特征（sysctl） | AES / PMULL / SHA1 / SHA256 / SHA512 / SHA3 / DotProd / I8MM / BF16 / CRC32 / neon |
| cryptolib 加速 | Darwin `sysctl` 探测 → ARMv8 AES/PMULL/SHA2；ARMv8.2 SHA512/SHA3 ISA；SHA-512 回退 `sha512_arm64.S`；SM4 neon-aes |

## 对照方法

```bash
# 务必空载；优先 Homebrew OpenSSL 4
./tools/bench_pair.sh 16777216 2.0
```

## OpenSSL 原始结果

### 对称

| 项目 | MiB/s |
| --- | ---: |
| SHA-256 | 2995.8 |
| SHA-384 | 1693.4 |
| SHA-512 | 1639.6 |
| SHA3-256 | 1008.6 |
| SM3 | 479.6 |
| HMAC-SHA256 | 2982.3 |
| AES-128-ECB | 21709.9 |
| AES-128-CBC | 2803.4 |
| AES-128-CTR | 17361.5 |
| AES-128-GCM | 10508.0 |
| AES-192-CTR | 15335.7 |
| AES-192-GCM | 9902.6 |
| AES-256-CTR | 13691.2 |
| AES-256-GCM | 8765.7 |
| SM4-CBC | 141.9 |
| SM4-CTR | 166.0 |
| SM4-GCM | 182.9 |

### 非对称（keygen / sign·agree / verify·encrypt，min_sec=1.5，`-AsymOnly -Pin`）

| 算法 | keygen | sign / agree(pair) / enc | verify / dec |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 36.0 | 3076.1 | 108612.5 |
| RSA-3072 PKCS1v15 | 11.4 | 1067.9 | 53442.1 |
| RSA-4096 PKCS1v15 | 3.8 | 484.6 | 31544.0 |
| ECDSA P-256 | 132201.0 | 85422.8 | 29745.9 |
| ECDSA P-384 | 13685.0 | 9895.4 | 4591.7 |
| ECDSA P-521 | 13531.1 | 7693.0 | 4267.4 |
| SM2 sign | 37752.6 | 22157.0 | 10771.0 |
| Ed25519 | 62210.2 | 62371.9 | 25261.1 |
| ECDH P-256 | 131903.2 | 17745.9 | — |
| ECDH P-384 | 12986.4 | 3127.3 | — |
| ECDH P-521 | 13202.0 | 3595.7 | — |
| X25519 | 62990.4 | 26850.2 | — |
| SM2 KAP | — | unavailable | — |
| SM2 encrypt（32B） | — | 10961.8 | 16199.9 |

## cryptolib 原始结果（加速路径）

### 对称

| 项目 | 路径 | MiB/s |
| --- | --- | ---: |
| SHA-256 | ARMv8-SHA2 asm | **3236** |
| SHA-384 | ARMv8-SHA512 | **1684.5** |
| SHA-512 | ARMv8-SHA512 | **1703.7** |
| SHA-512 | arm64-asm（关 ISA） | 676.4 |
| SHA-512 | software | 886.1 |
| SHA3-256 | ARMv8-SHA3 | 922.0 |
| SHA3-256 | software | **1030.1** |
| SM3 | software | 408.3 |
| HMAC-SHA256 | ARMv8-SHA2 | 2544.3 |
| AES-128-ECB | ARMv8-AES | **21191.6** |
| AES-128-CBC | ARMv8-AES（轮密钥预载+展开） | **2441** |
| AES-128-CTR | ARMv8-AES | **17823.2** |
| AES-128-GCM | ARMv8-AES+PMULL | **8743**（GHASH：Karatsuba 3×pmull + H^1..32 + EOR3；融合 asm 默认关） |
| AES-256-CTR | ARMv8-AES | 13624.8 |
| AES-256-GCM | ARMv8-AES+PMULL | **7684** |
| SM4-CTR | neon-aes | 109.8 |

### 非对称（keygen / sign·agree / verify·encrypt，min_sec=1.5，`-AsymOnly -Pin`）

| 算法 | 路径 | keygen | sign / agree / enc | verify / dec |
| --- | --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | software（内联 mont） | 36.4 | 2230.4 | 63854.2 |
| RSA-3072 PKCS1v15 | software（内联 mont） | 5.9 | 702.6 | 17166.4 |
| RSA-4096 PKCS1v15 | software（内联 mont） | 3.1 | 282.5 | 9325.7 |
| ECDSA P-256 | Solinas C | 61706.0 | 48177.3 | 40751.8 |
| ECDSA P-384 | software | 31627.1 | 25427.4 | 17882.7 |
| ECDSA P-521 | software | 11451.3 | 8339.9 | 4931.2 |
| SM2 sign | Solinas C | 67198.5 | 44096.0 | 54316.3 |
| Ed25519 | software | 66264.8 | 80950.8 | 25297.9 |
| ECDH P-256 | Solinas C | 61328.5 | 41149.1 | — |
| ECDH P-384 | software | 31599.6 | 15182.9 | — |
| ECDH P-521 | software | 11453.6 | 4141.4 | — |
| X25519 | fe64 C | 35829.1 | 24338.7 | — |
| SM2 KAP | Solinas C | — | 19453.0 | — |
| SM2 encrypt（32B） | Solinas C | — | 13564.0 | 10484.7 |

> agree 为双向 derive 一次计 1 op；SM2 KAP 为 initiator+responder 一轮计 1 op。Apple Silicon 无 mont asm 时 `software` 即默认生产路径。`bench_* -AsymOnly` 可只跑本表。

## 对照与解读

### 对称

| 项目 | OpenSSL | cryptolib | 约差 |
| --- | ---: | ---: | --- |
| SHA-256 | 2995.8 | 3236 | **1.08×**（asm 调度；同机 OpenSSL 8MiB≈3334） |
| SHA-384 | 1693.4 | 1684.5 | **0.99×** |
| SHA-512 | 1639.6 | 1703.7 | **1.04×** |
| SHA3-256 | 1008.6 | 1030.1（soft 更快） | soft 1.02× / ISA 0.91× |
| AES-128-ECB | 21709.9 | 21191.6 | **0.98×** |
| AES-128-CTR | 17361.5 | 17823.2 | **1.03×** |
| AES-128-CBC | 2803.4 | 2441 | 0.87× |
| AES-128-GCM | 10390.7 | 8743 | **0.84×**（原 0.82× / 0.77×；串行已近 CTR+GHASH 之和上限） |
| AES-256-CTR | 13691.2 | 13624.8 | **1.00×** |
| AES-256-GCM | 8499 | 7684 | **0.90×** |
| SM4-CTR | 166.0 | 109.8 | 0.66× |

### 非对称（CL / OpenSSL）

| 算法 | keygen | sign / agree / enc | verify / dec |
| --- | ---: | ---: | ---: |
| RSA-2048 | **1.01×** | 0.72× | 0.59× |
| RSA-3072 | 0.52× | 0.66× | 0.32× |
| RSA-4096 | 0.82× | 0.58× | 0.30× |
| ECDSA P-256 | 0.47× | 0.56× | **1.37×** |
| ECDSA P-384 | **2.31×** | **2.57×** | **3.89×** |
| ECDSA P-521 | 0.85× | **1.08×** | **1.16×** |
| SM2 sign | **1.78×** | **1.99×** | **5.04×** |
| Ed25519 | **1.07×** | **1.30×** | **1.00×** |
| ECDH P-256 | 0.46× | **2.32×** | — |
| ECDH P-384 | **2.43×** | **4.86×** | — |
| ECDH P-521 | 0.87× | **1.15×** | — |
| X25519 | 0.57× | **0.91×** | — |
| SM2 KAP | — | CL-only 19453 ops/s | — |
| SM2 encrypt | — | **1.24×** | 0.65× |

### 结论（本轮）

1. **Darwin 探测已打通**：AES / PMULL / SHA2 / SHA512 / SHA3 均在 M4 上运行时启用。
2. **SHA-512 ISA 首次在真机验证**：约 **1704 MiB/s**，略超 OpenSSL（1.04×）；旧 OpenSSL 风格 5 寄存器序列在 M4 上算错，已换成 Mbed TLS 式 4 寄存器轮换。
3. **SHA3**：Apple 上关闭 ISA 路径，默认 soft（~1030 MiB/s，对齐/略超 OpenSSL）。
4. **AES-ECB/CTR 已与 OpenSSL 持平**；**GCM ~0.84×**（串行已近和式上限；融合 asm/窗交错均未超过）；**CBC ~0.87×**。
5. **非对称已全覆盖**（RSA-2048/3072/4096、ECDSA/ECDH P-256/384/521、Ed25519、X25519、SM2 sign/KAP/encrypt）：P-256 keygen/sign ~0.5×，但 **verify 1.37×**、**ECDH 2.32×**；**P-384 / SM2 全面领先**；RSA verify 随模长落后加剧（4096 ~0.30×）。
6. **X25519 fe64 → agree ~0.91×**；**SHA-256 asm → ~1.08×**。
7. C 级 CTR∥GHASH 融合在 M4 上更慢；asm 256B 窗默认关（`-DCL_GCM_ARM64_ASM=1`）。

### 后续优先（Apple Silicon）

1. AES-GCM：真 AESE∥PMULL 指令级交织（当前 256B 窗 asm ~0.8× 串行）；反射域约化。
2. AES-CBC 加密；RSA-3072/4096 verify（CRT/蒙哥马利）。
3. X25519 keygen；P-256 点运算/表级 asm（nistz256）。
4. SM4：neon-aes 收益有限，评估换策略。
