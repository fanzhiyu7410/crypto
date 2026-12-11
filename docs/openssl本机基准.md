# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要/签名，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。  
非对称：双方均按 `min_sec` 墙钟循环。SM2 KAP 仅 cryptolib。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-11 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw` |
| 口径 | **bulk=64 MiB，min_sec=3.0**（同次成对；非对称同 min_sec） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX / IFMA / GFNI |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES：BE-vpaddd + 轮主序 + schoolbook GHASH；SHA-512 K 折进调度；SM3 BMI2；SM4 AVX512-GFNI；RSA IFMA；P-256/SM2 8-bit 固定基；SM2 KAP 缓存/Mont；Ed25519 comb；X25519 fe64 |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3` | 同左 |

```powershell
# 务必空载
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
.\tools\bench_pair.ps1
```

---

## 抖动说明（必读）

1. **只信同次成对倍数**；绝对值随睿频/温度波动。
2. **必须空载**：IFMA 对 CPU 争用敏感，短 burst 也会偏向 OpenSSL。
3. 非对称与摘要/对称一样按 `min_sec` 墙钟计时。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.033s | **1540.4** | 73 |
| SHA-512 | 3.055s | **733.1** | 35 |
| SM3 | 3.163s | **182.1** | 9 |
| HMAC-SHA256 | 3.039s | **1600.6** | 76 |
| AES-128-ECB | 3.005s | **6645.1** | 312 |
| AES-128-CBC | 3.006s | **1894.6** | 89 |
| AES-128-CTR | 3.007s | **6492.5** | 305 |
| AES-128-GCM | 3.001s | **7571.2** | 355 |
| AES-256-GCM | 3.010s | **7846.2** | 369 |
| SM4-CBC | 3.339s | **115.0** | 6 |
| SM4-CTR | 3.144s | **122.1** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 27.8 | sign **3690.9** | **54882.9** |
| ECDSA P-256 | 5803.8 | sign **39943.2** | **15882.5** |
| SM2 sign | 2730.0 | sign **2756.2** | **3067.1** |
| Ed25519 | 11668.6 | sign **28828.2** | **10253.9** |
| ECDH P-256 | — | agree **9787.4** | — |
| X25519 | — | agree **16741.1** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.028s | **1627.7** | 77 |
| SHA-512 | BMI2 | 3.059s | **648.6** | 31 |
| SM3 | BMI2 | 3.162s | **323.9** | 16 |
| HMAC-SHA256 | SHA-NI | 3.033s | **1624.7** | 77 |
| AES-128-ECB | AES-NI | 3.000s | **6377.8** | 299 |
| AES-128-CBC | AES-NI | 3.026s | **1818.8** | 86 |
| AES-128-CTR | VAES | 3.004s | **7733.4** | 363 |
| AES-128-GCM | VAES+VPCLMUL | 3.008s | **6702.6** | 315 |
| AES-256-GCM | VAES+VPCLMUL | 3.001s | **6589.6** | 309 |
| SM4-CBC | avx512-gfni | 3.098s | **144.6** | 7 |
| SM4-CTR | avx512-gfni | 3.076s | **811.3** | 39 |
| SM4-GCM | avx512-gfni | 3.001s | **831.6** | 39 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 22.2 | sign **3806.8** | **58438.6** |
| ECDSA P-256 | 370.4 | sign **40987.8** | **28770.4** |
| SM2 sign | 299.8 | sign **28723.9** | **35916.0** |
| Ed25519 | 8424.6 | sign **46634.8** | **13223.2** |
| ECDH P-256 | — | agree **25458.6** | — |
| X25519 | — | agree **15976.3** | — |
| SM2 KAP | — | exchange **12126.5** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 1540.4 | 290.2 | SHA-NI **1627.7** |
| SHA-512 | **733.1** | 455.8 | BMI2 648.6 |
| SM3 | 182.1 | 180.8 | BMI2 **323.9** |
| HMAC-SHA256 | 1600.6 | 288.8 | SHA-NI **1624.7** |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | **6645.1** | 6377.8 | ~1.04× |
| AES-128-CBC | **1894.6** | 1818.8 | ~1.04× |
| AES-128-CTR | 6492.5 | **7733.4** | 超 OpenSSL |
| AES-128-GCM | **7571.2** | 6702.6 | ~1.13× |
| AES-256-GCM | **7846.2** | 6589.6 | ~1.19× |
| SM4-CBC | 115.0 | **144.6** | 超 OpenSSL |
| SM4-CTR | 122.1 | **811.3** | 超 OpenSSL ~6.6× |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | 3690.9 | **3806.8** | 超 OpenSSL |
| RSA-2048 | verify | 54882.9 | **58438.6** | 超 OpenSSL |
| ECDSA P-256 | sign | 39943.2 | **40987.8** | 超 OpenSSL |
| ECDSA P-256 | verify | 15882.5 | **28770.4** | 超 OpenSSL |
| SM2 | sign | 2756.2 | **28723.9** | 超 OpenSSL |
| SM2 | verify | 3067.1 | **35916.0** | 超 OpenSSL |
| Ed25519 | sign | 28828.2 | **46634.8** | 超 OpenSSL ~1.62× |
| Ed25519 | verify | 10253.9 | **13223.2** | 超 OpenSSL ~1.29× |
| ECDH P-256 | agree | 9787.4 | **25458.6** | 超 OpenSSL |
| X25519 | agree | **16741.1** | 15976.3 | ~1.05× |
| SM2 KAP | exchange | — | **12126.5** | 仅 cryptolib |

---

## 解读要点

1. **AES-128-CTR** 同次超过 OpenSSL；**AES-GCM** 约 **1.13–1.19×**。
2. **SHA-512** 约 **1.13×**；SM3 / SM4 仍明显超过 OpenSSL 软件实现。
3. **ECDSA / RSA / SM2 / Ed25519 / ECDH** 多数量级超或持平；**X25519** 约 1.05×；**SM2 KAP** 约 **12127 ops/s**。
4. **仍可继续抠**：AES-GCM、SHA-512。
5. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。

---

## 后续：多平台 ISA（规划）

软实现（纯 C）已跨平台。汇编/加速按 **运行时指令集探测** 分发，不绑具体 CPU 型号：

| 平台 | 探测与热路径方向 |
| --- | --- |
| Intel / AMD x86_64 | 已有：AES-NI/VAES、SHA-NI、PCLMUL/VPCLMUL、BMI2/ADX、AVX2/AVX512、GFNI、IFMA；统一走 `cl_cpu_features()` |
| 苹果 Apple Silicon | 新增 aarch64：NEON + AES/SHA2/SHA3/PMULL（FEAT_*）；CTR/GCM/摘要走 ACLE intrinsic 或 `.S` |
| 高通等 Arm | 同 aarch64 路径；按 HWCAP/ID_AA64ISAR* 选 AES/SHA/PMULL；无对应位则软实现 |
| 构建 | CMake 按 arch 编入可选 `.S`/intrinsic 单元；缺 ISA 时链接软回退，运行时再选最快可用路径 |

原则：同一 API；热路径 `if (feat) asm else soft`；CI 至少覆盖 x86_64 + 一种 aarch64。
