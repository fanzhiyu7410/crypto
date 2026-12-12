# 基准测试（Windows）

本机 **OpenSSL** 与 **cryptolib** 的成对性能对照。双方 **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要/签名，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。  
非对称：双方均按 `min_sec` 墙钟循环。SM2 KAP 仅 cryptolib。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-12 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | 0.3.0 **Release**（`bench_hw`） |
| 口径 | **bulk=64 MiB，min_sec=3.0**（同次成对；非对称同 min_sec） |
| CPU | Intel i7-11700（Rocket Lake，AVX-512 + VAES + VPCLMUL + GFNI） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX / IFMA / GFNI |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES ECB/CTR、VAES+VPCLMUL GCM（512B 融合窗）；SHA-512/384 BMI2；SHA3 AVX2 Keccak-f[1600]；SM3 BMI2；SM4 GFNI；RSA IFMA 双流 20/30/40；P-256/SM2/P-384 紧凑域；Ed25519 comb；X25519 fe64 |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3` | 同左 |

```powershell
# 务必空载
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
.\tools\bench_pair.ps1 64MB 3.0
```

> 其他平台：macOS 见 [`基准测试macOS.md`](基准测试macOS.md)，Android 见 [`基准测试android.md`](基准测试android.md)。

---

## 抖动说明（必读）

1. **只信同次成对倍数**；绝对值随睿频/温度/负载波动。
2. **必须空载**：IFMA / AVX-512（含 VAES GCM）对 CPU 争用与降频敏感。
3. 非对称与摘要/对称一样按 `min_sec` 墙钟计时。
4. 同一 OpenSSL 版本在不同时段可能因库更新/CPU 状态选择不同 EVP 实现（例如 AES-GCM 从 ~7.3 升到 ~8.9 GiB/s），因此 **跨日期的绝对值不可直接对比**。
5. 本文取连续多轮成对复测中机器状态正常的一轮；CTR/ECB/CBC/摘要跨轮波动约 ±5%。
6. **AES-GCM 对持续 AVX-512 负载降频最敏感**：`bench_hw` 中 GCM 位于多组 AES 之后，cryptolib 实测在 5.5–7.7 GiB/s 间波动，OpenSSL 在 7.8–8.9 GiB/s 间波动。表中单轮 GCM 数值（尤其 AES-256）可能偏低；差距应以多轮区间估计，约 1.2×。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.033s | **1603.8** | 76 |
| SHA-512 | 3.035s | **738.1** | 35 |
| SHA-384 | 3.056s | **732.9** | 35 |
| SHA3-256 | 3.044s | **462.5** | 22 |
| SM3 | 3.122s | **184.5** | 9 |
| HMAC-SHA256 | 3.001s | **1599.5** | 75 |
| AES-128-ECB | 3.001s | **7697.6** | 361 |
| AES-128-CBC | 3.031s | **1879.5** | 89 |
| AES-128-CTR | 3.001s | **7401.0** | 347 |
| AES-128-GCM | 3.007s | **8919.1** | 419 |
| AES-192-CTR | 3.008s | **7553.0** | 355 |
| AES-192-GCM | 3.004s | **8757.7** | 411 |
| AES-256-CTR | 3.005s | **7261.7** | 341 |
| AES-256-GCM | 3.004s | **8669.7** | 407 |
| SM4-CBC | 3.282s | **117.0** | 6 |
| SM4-CTR | 3.222s | **119.2** | 6 |
| SM4-GCM | 3.083s | **124.5** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 13.6 | sign **3188.1** | **52357.3** |
| RSA-3072 PKCS1v15 | 19.5 | sign **1326.9** | **26588.9** |
| RSA-4096 PKCS1v15 | 3.0 | sign **654.6** | **15973.1** |
| ECDSA P-256 | 6557.4 | sign **39875.3** | **15354.9** |
| ECDSA P-384 | 1272.3 | sign **1182.3** | **1467.3** |
| SM2 sign | 2613.7 | sign **2750.1** | **3090.1** |
| Ed25519 | 12300.1 | sign **28496.9** | **9964.0** |
| ECDH P-256 | — | agree **9366.6** | — |
| ECDH P-384 | — | agree **626.9** | — |
| X25519 | — | agree **16365.9** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.024s | **1587.2** | 75 |
| SHA-512 | BMI2 | 3.053s | **649.8** | 31 |
| SHA-384 | BMI2 | 3.030s | **654.9** | 31 |
| SHA3-256 | **AVX2 Keccak** | 3.111s | **452.6** | 22 |
| SM3 | BMI2 | 3.201s | **319.9** | 16 |
| HMAC-SHA256 | SHA-NI | 3.034s | **1560.8** | 74 |
| AES-128-ECB | VAES | 3.004s | **8629.8** | 405 |
| AES-128-CBC | AES-NI | 3.025s | **1819.7** | 86 |
| AES-128-CTR | VAES | 3.002s | **8122.2** | 381 |
| AES-128-GCM | VAES+VPCLMUL | 3.008s | **7403.8** | 348 |
| AES-192-CTR | VAES | 3.002s | **7674.2** | 360 |
| AES-192-GCM | VAES+VPCLMUL | 3.004s | **7201.1** | 338 |
| AES-256-CTR | VAES | 3.008s | **7914.7** | 372 |
| AES-256-GCM | VAES+VPCLMUL | 3.001s | **5929.2** | 278 |
| SM4-CBC | avx512-gfni | 3.032s | **147.8** | 7 |
| SM4-CTR | avx512-gfni | 3.034s | **801.6** | 38 |
| SM4-GCM | avx512-gfni | 3.070s | **792.2** | 38 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 7.2 | sign **3337.8** | **75487.2** |
| RSA-3072 PKCS1v15 | 9.6 | sign **1396.9** | **31887.9** |
| RSA-4096 PKCS1v15 | 5.4 | sign **648.9** | **26042.1** |
| ECDSA P-256 | 379.9 | sign **41105.9** | **29796.9** |
| ECDSA P-384 | 57.8 | sign **6355.3** | **3800.8** |
| SM2 sign | 425.0 | sign **29177.6** | **34405.9** |
| Ed25519 | 7616.1 | sign **45732.8** | **13075.4** |
| ECDH P-256 | — | agree **25855.4** | — |
| ECDH P-384 | — | agree **3173.9** | — |
| X25519 | — | agree **15732.1** | — |
| SM2 KAP | — | exchange **11756.9** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差（加速 vs OpenSSL） |
| --- | ---: | ---: | ---: | --- |
| SHA-256 | 1603.8 | 265.7 | SHA-NI **1587.2** | 持平（~1.01×） |
| SHA-512 | **738.1** | 441.5 | BMI2 649.8 | ~1.14×（落后） |
| SHA-384 | **732.9** | 447.4 | BMI2 654.9 | ~1.12×（落后） |
| SHA3-256 | 462.5 | 345.6 | AVX2 **452.6** | 持平（~1.02×） |
| SM3 | 184.5 | 177.5 | BMI2 **319.9** | 超 ~1.73× |
| HMAC-SHA256 | **1599.5** | 270.1 | SHA-NI 1560.8 | 持平（~1.03×） |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | 7697.6 | **8629.8** | 超 OpenSSL ~1.12× |
| AES-128-CBC | **1879.5** | 1819.7 | ~1.03×（略落后） |
| AES-128-CTR | 7401.0 | **8122.2** | 超 OpenSSL ~1.10× |
| AES-128-GCM | **8919.1** | 7403.8 | ~1.20×（落后，波动见说明 6） |
| AES-192-CTR | 7553.0 | **7674.2** | 持平（~1.02×） |
| AES-192-GCM | **8757.7** | 7201.1 | ~1.22×（落后，波动见说明 6） |
| AES-256-CTR | 7261.7 | **7914.7** | 超 OpenSSL ~1.09× |
| AES-256-GCM | **8669.7** | 5929.2 | ~1.46×（本轮离群；多轮约 1.2×） |
| SM4-CBC | 117.0 | **147.8** | 超 OpenSSL ~1.26× |
| SM4-CTR | 119.2 | **801.6** | 超 OpenSSL ~6.73× |
| SM4-GCM | 124.5 | **792.2** | 超 OpenSSL ~6.36× |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **3188.1** | 3337.8 | ~1.05×（略落后） |
| RSA-2048 | verify | 52357.3 | **75487.2** | 超 OpenSSL ~1.44× |
| RSA-3072 | sign | 1326.9 | **1396.9** | 超 OpenSSL ~1.05× |
| RSA-3072 | verify | 26588.9 | **31887.9** | 超 OpenSSL ~1.20× |
| RSA-4096 | sign | 654.6 | **648.9** | 持平（~1.01×） |
| RSA-4096 | verify | 15973.1 | **26042.1** | 超 OpenSSL ~1.63× |
| ECDSA P-256 | sign | 39875.3 | **41105.9** | 超 OpenSSL ~1.03× |
| ECDSA P-256 | verify | 15354.9 | **29796.9** | 超 OpenSSL ~1.94× |
| ECDSA P-384 | sign | 1182.3 | **6355.3** | 超 OpenSSL ~5.38× |
| ECDSA P-384 | verify | 1467.3 | **3800.8** | 超 OpenSSL ~2.59× |
| SM2 | sign | 2750.1 | **29177.6** | 超 OpenSSL ~10.61× |
| SM2 | verify | 3090.1 | **34405.9** | 超 OpenSSL ~11.13× |
| Ed25519 | sign | 28496.9 | **45732.8** | 超 OpenSSL ~1.61× |
| Ed25519 | verify | 9964.0 | **13075.4** | 超 OpenSSL ~1.31× |
| ECDH P-256 | agree | 9366.6 | **25855.4** | 超 OpenSSL ~2.76× |
| ECDH P-384 | agree | 626.9 | **3173.9** | 超 OpenSSL ~5.06× |
| X25519 | agree | **16365.9** | 15732.1 | ~1.04×（略落后） |
| SM2 KAP | exchange | — | **11756.9** | 仅 cryptolib |

---

## GCM 专项复测

`bench_hw` 中 GCM 位于多组 AES 之后，受 AVX-512 持续负载降频影响较大。单独运行
`bench_gcm_quick`（同样 64 MiB × ≥3s，无前置负载）可得到上界样本：

| 项目 | cryptolib 独立复测 |
| --- | ---: |
| AES-128-GCM | **7662.6** MiB/s |
| AES-192-GCM | **7684.2** MiB/s |
| AES-256-GCM | **7124.8** MiB/s |

即便按上界，仍落后 OpenSSL 的 8.3–8.9 GiB/s 约 1.1–1.2×；GCM 是当前对称路径的主要落后项。

---

## 解读要点

1. **SHA3-256 已追平 OpenSSL**：AVX2 Keccak-f[1600] 置换把吞吐从软件 FastLoop 的 ~346 MiB/s 提升到 452 MiB/s（约 1.3×），与 OpenSSL 462.5 MiB/s 基本持平。
2. **AES-GCM 是当前主要落后项**（约 1.2×）：本轮 OpenSSL 的 EVP GCM 稳定在 8.3–8.9 GiB/s；cryptolib 的 512B 融合窗已把 AES-128-GCM 从 ~6.95 提升到 ~7.66 GiB/s，但仍受 AVX-512 降频与 GHASH 调度限制，后续可继续优化（例如交错深度、降低持续 512-bit 占用）。
3. **AES-CTR / ECB 继续领先**：CTR 约 1.02–1.10×、ECB 约 1.12×；VAES 宽计数器与多块流水生效。
4. **AES-CBC** 与 OpenSSL 基本持平（串行依赖限制），可考虑多流并行。
5. **SHA-512/384** 使用 BMI2 汇编，仍落后 OpenSSL 约 12%–14%；后续可评估 AVX2 多块并行压缩。
6. **SM3 / SM4 CTR/GCM** 显著领先（SM3 ~1.73×，SM4-CTR/GCM ~6.4–6.7×）。
7. **SM2 / ECDSA P-384 / ECDH** 因固定基、紧凑域与窗口法显著超 OpenSSL；**RSA verify** 也明显领先。
8. **RSA-2048 sign 与 X25519** 仍略落后 4%–5%，是 x86 软件非对称路径的下一批候选优化点。
9. 绝对值受睿频影响，判断优化收益以 **同次成对倍数** 为准；GCM 请结合多轮区间。

---

## 后续：多平台 ISA（规划）

软实现（纯 C）已跨平台。汇编/加速按 **运行时指令集探测** 分发：

| 平台 | 探测与热路径方向 | 文档 |
| --- | --- | --- |
| Intel / AMD x86_64 | 已有：AES-NI/VAES、SHA-NI、PCLMUL/VPCLMUL、BMI2/ADX、AVX2 Keccak、AVX512、GFNI、IFMA 多档 | 本文 |
| 苹果 Apple Silicon | aarch64：NEON + AES/SHA2/SHA3/PMULL | [`基准测试macOS.md`](基准测试macOS.md) |
| 高通等 Arm | 同 aarch64；按 HWCAP 选择 | [`基准测试android.md`](基准测试android.md) |
| 构建 | CMake 按 arch 编入可选单元；缺 ISA 软回退 | — |

原则：同一 API；热路径 `if (feat) asm else soft`；CI 覆盖 x86_64 + 一种 aarch64。
