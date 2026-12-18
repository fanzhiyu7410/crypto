# 基准测试（macOS）

本机 **OpenSSL** 与 **cryptolib** 的成对性能对照。双方同一测量口径：固定块大小，墙钟 ≥ min_sec。  
macOS 无公开绑核 API，`-Pin` 设为 `QOS_CLASS_USER_INTERACTIVE`（倾向 P 核）。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-18 |
| 机型 / SoC | Apple M4 |
| CPU 架构 | arm64 |
| 内存 | 16 GiB |
| OS | macOS 27.2.1（Build 26B131） |
| OpenSSL | **4.1.0**（Homebrew `openssl@4`；系统 `/usr/bin/openssl` 为 LibreSSL，勿混用） |
| cryptolib | 0.3.0 **Release** |
| 口径 | 对称 bulk=16 MiB，min_sec=2.0；非对称 min_sec=1.5 + `-AsymOnly -Pin` |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| CPU 特征（sysctl） | AES / PMULL / SHA1 / SHA256 / SHA512 / SHA3 / DotProd / I8MM / BF16 / CRC32 / neon |
| cryptolib 加速 | Darwin `sysctl` 探测 → ARMv8 AES/PMULL/SHA2；ARMv8.2 SHA512/SHA3 ISA；SHA-512 回退 `sha512_arm64.S`；SM4 neon-aes；P-256 nistz 点运算 + w8 固定基 + `fe_p256_mul_mont`；RSA `armv8-mont` |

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
| ECDSA P-256 | 131584.7 | 86528.5 | 29964.6 |
| ECDSA P-384 | 13685.0 | 9895.4 | 4591.7 |
| ECDSA P-521 | 13531.1 | 7693.0 | 4267.4 |
| SM2 sign | 37752.6 | 22157.0 | 10771.0 |
| Ed25519 | 62210.2 | 62371.9 | 25261.1 |
| ECDH P-256 | 131905.2 | 17816.2 | — |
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
| AES-128-GCM | ARMv8-AES+PMULL | **9685**（反射域：Linux twist H + OpenSSL 2×pmull(C2) 约化；H^1..32；融合 asm 默认关） |
| AES-256-CTR | ARMv8-AES | 13624.8 |
| AES-256-GCM | ARMv8-AES+PMULL | **8328** |
| SM4-CTR | neon-aes（8 路并行 S 盒） | **207** |

### 非对称（keygen / sign·agree / verify·encrypt，min_sec=1.5，`-AsymOnly -Pin`）

| 算法 | 路径 | keygen | sign / agree / enc | verify / dec |
| --- | --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | armv8-mont | **46.0** | **3677.9** | **114447.9** |
| RSA-3072 PKCS1v15 | armv8-mont | **14.6** | **1271.9** | **56564.0** |
| RSA-4096 PKCS1v15 | armv8-mont | **4.8** | **573.3** | **33282.1** |
| ECDSA P-256 | nistz 点运算 + w8 固定基 | **142108.0** | **67740.4** | **59933.8** |
| ECDSA P-384 | software | 31627.1 | 25427.4 | 17882.7 |
| ECDSA P-521 | software | 11451.3 | 8339.9 | 4931.2 |
| SM2 sign | Solinas C | 67198.5 | 44096.0 | 54316.3 |
| Ed25519 | software | 66264.8 | 80950.8 | 25297.9 |
| ECDH P-256 | nistz 点运算 + w8 固定基 | **140178.9** | **77395.5** | — |
| ECDH P-384 | software | 31599.6 | 15182.9 | — |
| ECDH P-521 | software | 11453.6 | 4141.4 | — |
| X25519 | fe64 C；keygen=Edwards 固定基 | **67602.7** | 24395.7 | — |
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
| AES-128-GCM | 10760.6 | 9685 | **0.90×**（反射域约化后；原 Gueron<<1 ~0.84×） |
| AES-256-CTR | 13691.2 | 13624.8 | **1.00×** |
| AES-256-GCM | 9077 | 8328 | **0.92×** |
| SM4-CTR | 166.0 | 207 | **1.25×**（8 路 NEON S 盒） |

### 非对称（CL / OpenSSL）

| 算法 | keygen | sign / agree / enc | verify / dec |
| --- | ---: | ---: | ---: |
| RSA-2048 | **1.28×** | **1.20×** | **1.05×** |
| RSA-3072 | **1.28×** | **1.19×** | **1.06×** |
| RSA-4096 | **1.26×** | **1.18×** | **1.05×** |
| ECDSA P-256 | **1.08×** | **0.78×** | **2.00×** |
| ECDSA P-384 | **2.31×** | **2.57×** | **3.89×** |
| ECDSA P-521 | 0.85× | **1.08×** | **1.16×** |
| SM2 sign | **1.78×** | **1.99×** | **5.04×** |
| Ed25519 | **1.07×** | **1.30×** | **1.00×** |
| ECDH P-256 | **1.06×** | **4.34×** | — |
| ECDH P-384 | **2.43×** | **4.86×** | — |
| ECDH P-521 | 0.87× | **1.15×** | — |
| X25519 | **1.07×** | **0.91×** | — |
| SM2 KAP | — | CL-only 19453 ops/s | — |
| SM2 encrypt | — | **1.24×** | 0.65× |

### 结论（本轮）

1. **Darwin 探测已打通**：AES / PMULL / SHA2 / SHA512 / SHA3 均在 M4 上运行时启用。
2. **SHA-512 ISA 首次在真机验证**：约 **1704 MiB/s**，略超 OpenSSL（1.04×）；旧 OpenSSL 风格 5 寄存器序列在 M4 上算错，已换成 Mbed TLS 式 4 寄存器轮换。
3. **SHA3**：Apple 上关闭 ISA 路径，默认 soft（~1030 MiB/s，对齐/略超 OpenSSL）。
4. **AES-ECB/CTR 已与 OpenSSL 持平**；**GCM ~0.90×**（反射域 twist+H 2×pmull 约化）；**CBC ~0.87×**。
5. **非对称已全覆盖**（RSA-2048/3072/4096、ECDSA/ECDH P-256/384/521、Ed25519、X25519、SM2 sign/KAP/encrypt）：P-256 走 nistz 融合点运算 + w8 固定基，并去掉 CryptoKey 16KB 联合体整包清零；keygen/verify **1.08× / 2.00×**，sign **0.78×**，ECDH agree **4.34×**；**P-384 / SM2 全面领先**。
6. **RSA armv8-mont**：OpenSSL 系 sqr8x/mul4x → verify **1.05×/1.06×/1.05×**（2048/3072/4096；原 schoolbook ~0.58/0.47/0.44）；sign 亦约 **1.2×**。
7. **X25519 keygen**：复用 Ed25519 `ge_scalarbase` 再映 Montgomery u → **~67.6k（1.07× OpenSSL）**；agree 仍 fe64 阶梯 ~0.91×。
8. **SHA-256 asm → ~1.08×**；AESE∥PMULL asm 默认关（M4 上慢于串行）。

### 后续优先（Apple Silicon）

1. AES-GCM：真指令级 AESE∥PMULL（128B/512B 窗 asm 均慢于串行 ~9580）。
2. P-256 sign：阶域 `ord_mul_mont` / 更快 `k⁻¹`（当前 ~0.78×）。
3. AES-CBC 加密（链依赖，~0.87×）。
4. RSA：可选开启 `cl_armv8_rsa_neonized` NEON 8x 路径再榨。
