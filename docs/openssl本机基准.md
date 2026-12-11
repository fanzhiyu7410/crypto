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
| cryptolib 加速要点 | AES VAES：BE-vpaddd 计数器 + 轮主序 + schoolbook GHASH；SHA-512 K 折进调度；SM3 BMI2；SM4 AVX512-GFNI；RSA IFMA；P-256/SM2 8-bit 固定基；SM2 KAP 缓存/Mont；Ed25519 comb；X25519 fe64 |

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
| SHA-256 | 3.012s | **1593.4** | 75 |
| SHA-512 | 3.009s | **744.5** | 35 |
| SM3 | 3.005s | **191.7** | 9 |
| HMAC-SHA256 | 3.033s | **1624.6** | 77 |
| AES-128-ECB | 3.011s | **7460.6** | 351 |
| AES-128-CBC | 3.009s | **1914.5** | 90 |
| AES-128-CTR | 3.000s | **6996.5** | 328 |
| AES-128-GCM | 3.003s | **7778.3** | 365 |
| AES-256-GCM | 3.010s | **7760.5** | 365 |
| SM4-CBC | 3.390s | **113.3** | 6 |
| SM4-CTR | 3.194s | **120.2** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 25.2 | sign **3772.7** | **52964.8** |
| ECDSA P-256 | 3586.8 | sign **41070.9** | **15838.6** |
| SM2 sign | 1707.9 | sign **2760.0** | **3028.3** |
| Ed25519 | 7764.0 | sign **28607.7** | **10064.8** |
| ECDH P-256 | — | agree **9477.6** | — |
| X25519 | — | agree **16323.7** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.009s | **1637.6** | 77 |
| SHA-512 | BMI2 | 3.017s | **657.6** | 31 |
| SM3 | BMI2 | 3.030s | **316.9** | 15 |
| HMAC-SHA256 | SHA-NI | 3.018s | **1632.8** | 77 |
| AES-128-ECB | AES-NI | 3.001s | **6718.7** | 315 |
| AES-128-CBC | AES-NI | 3.002s | **1812.0** | 85 |
| AES-128-CTR | VAES | 3.002s | **7398.3** | 347 |
| AES-128-GCM | VAES+VPCLMUL | 3.002s | **6460.5** | 303 |
| AES-256-GCM | VAES+VPCLMUL | 3.007s | **6363.7** | 299 |
| SM4-CBC | avx512-gfni | 3.059s | **146.5** | 7 |
| SM4-CTR | avx512-gfni | 3.043s | **799.3** | 38 |
| SM4-GCM | avx512-gfni | 3.020s | **826.4** | 39 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 8.1 | sign **3579.8** | **53447.9** |
| ECDSA P-256 | 308.2 | sign **39745.3** | **28553.0** |
| SM2 sign | 349.7 | sign **27280.2** | **34032.1** |
| Ed25519 | 7993.6 | sign **45364.4** | **12826.0** |
| ECDH P-256 | — | agree **24369.4** | — |
| X25519 | — | agree **15616.6** | — |
| SM2 KAP | — | exchange **11707.6** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 1593.4 | 290.6 | SHA-NI **1637.6** |
| SHA-512 | **744.5** | 445.9 | BMI2 657.6 |
| SM3 | 191.7 | 181.1 | BMI2 **316.9** |
| HMAC-SHA256 | 1624.6 | 288.6 | SHA-NI **1632.8** |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | **7460.6** | 6718.7 | ~1.11× |
| AES-128-CBC | **1914.5** | 1812.0 | ~1.06× |
| AES-128-CTR | 6996.5 | **7398.3** | 超 OpenSSL |
| AES-128-GCM | **7778.3** | 6460.5 | ~1.20× |
| AES-256-GCM | **7760.5** | 6363.7 | ~1.22× |
| SM4-CBC | 113.3 | **146.5** | 超 OpenSSL |
| SM4-CTR | 120.2 | **799.3** | 超 OpenSSL ~6.7× |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **3772.7** | 3579.8 | ~1.05× |
| RSA-2048 | verify | 52964.8 | **53447.9** | 超 OpenSSL |
| ECDSA P-256 | sign | **41070.9** | 39745.3 | ~1.03× |
| ECDSA P-256 | verify | 15838.6 | **28553.0** | 超 OpenSSL |
| SM2 | sign | 2760.0 | **27280.2** | 超 OpenSSL |
| SM2 | verify | 3028.3 | **34032.1** | 超 OpenSSL |
| Ed25519 | sign | 28607.7 | **45364.4** | 超 OpenSSL |
| Ed25519 | verify | 10064.8 | **12826.0** | 超 OpenSSL |
| ECDH P-256 | agree | 9477.6 | **24369.4** | 超 OpenSSL |
| X25519 | agree | **16323.7** | 15616.6 | ~1.05× |
| SM2 KAP | exchange | — | **11707.6** | 仅 cryptolib（较上轮 ~1390 约 8.4×） |

---

## 解读要点

1. **AES-128-CTR**：大端 `vpaddd` 计数器 + 轮主序 8×ZMM 后 **超过 OpenSSL**。
2. **AES-GCM**：schoolbook VPCLMUL + 交错后约 **1.20–1.22×**（此前约 1.5–1.7×）。
3. **SM2 KAP**：跳过重复验点、阶 Montgomery 标量、ZA 缓存、临时点一次窗 → **~11700 ops/s**（此前 ~1390）。
4. **SHA-512**：K 折进调度后约 **1.13×**，仍有小幅差距。
5. **仍可继续抠**：AES-GCM、SHA-512；其余非对称多已追平或超过。
6. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。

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
