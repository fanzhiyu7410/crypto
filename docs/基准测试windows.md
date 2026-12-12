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
| cryptolib 加速要点 | AES VAES ECB/CTR/GCM；SHA-512/384 BMI2；SHA3 AVX2 Keccak-f[1600]；SM3 BMI2；SM4 GFNI；RSA IFMA 双流 20/30/40；P-256/SM2/P-384 紧凑域；Ed25519 comb；X25519 fe64 |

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
4. 本文数据来自连续两轮成对复测（两轮趋势一致）；下表取第二轮。
5. 同一 OpenSSL 版本在不同时段可能因库更新/CPU 状态选择不同 EVP 实现（例如本轮 AES-GCM 明显快于历史记录），因此 **跨日期的绝对值不可直接对比**。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.041s | **1578.2** | 75 |
| SHA-512 | 3.022s | **720.0** | 34 |
| SHA-384 | 3.064s | **731.0** | 35 |
| SHA3-256 | 3.003s | **447.6** | 21 |
| SM3 | 3.133s | **183.9** | 9 |
| HMAC-SHA256 | 3.026s | **1586.1** | 75 |
| AES-128-ECB | 3.000s | **7465.5** | 350 |
| AES-128-CBC | 3.005s | **1873.9** | 88 |
| AES-128-CTR | 3.003s | **7117.3** | 334 |
| AES-128-GCM | 3.001s | **8296.3** | 389 |
| AES-192-CTR | 3.007s | **7150.4** | 336 |
| AES-192-GCM | 3.005s | **8369.9** | 393 |
| AES-256-CTR | 3.003s | **6799.4** | 319 |
| AES-256-GCM | 3.006s | **8345.3** | 392 |
| SM4-CBC | 3.393s | **113.2** | 6 |
| SM4-CTR | 3.244s | **118.4** | 6 |
| SM4-GCM | 3.100s | **123.9** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 21.8 | sign **3769.9** | **52886.5** |
| RSA-3072 PKCS1v15 | 6.3 | sign **1351.6** | **27774.5** |
| RSA-4096 PKCS1v15 | 1.8 | sign **668.4** | **16577.5** |
| ECDSA P-256 | 6849.3 | sign **41283.8** | **15851.9** |
| ECDSA P-384 | 1195.6 | sign **1198.1** | **1426.3** |
| SM2 sign | 2757.1 | sign **2762.1** | **3110.3** |
| Ed25519 | 12903.2 | sign **28894.9** | **10246.9** |
| ECDH P-256 | — | agree **9676.5** | — |
| ECDH P-384 | — | agree **626.7** | — |
| X25519 | — | agree **16478.1** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.035s | **1581.7** | 75 |
| SHA-512 | BMI2 | 3.001s | **661.2** | 31 |
| SHA-384 | BMI2 | 3.076s | **645.0** | 31 |
| SHA3-256 | **AVX2 Keccak** | 3.119s | **451.4** | 22 |
| SM3 | BMI2 | 3.182s | **321.8** | 16 |
| HMAC-SHA256 | SHA-NI | 3.013s | **1571.7** | 74 |
| AES-128-ECB | VAES | 3.001s | **8316.7** | 390 |
| AES-128-CBC | AES-NI | 3.033s | **1835.9** | 87 |
| AES-128-CTR | VAES | 3.006s | **8493.7** | 399 |
| AES-128-GCM | VAES+VPCLMUL | 3.002s | **7099.5** | 333 |
| AES-192-CTR | VAES | 3.003s | **8502.4** | 399 |
| AES-192-GCM | VAES+VPCLMUL | 3.007s | **7363.5** | 346 |
| AES-256-CTR | VAES | 3.005s | **8477.1** | 398 |
| AES-256-GCM | VAES+VPCLMUL | 3.002s | **6950.4** | 326 |
| SM4-CBC | avx512-gfni | 3.396s | **150.7** | 8 |
| SM4-CTR | avx512-gfni | 3.044s | **819.9** | 39 |
| SM4-GCM | avx512-gfni | 3.005s | **830.5** | 39 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 13.0 | sign **3592.3** | **77013.8** |
| RSA-3072 PKCS1v15 | 17.0 | sign **1440.3** | **32960.9** |
| RSA-4096 PKCS1v15 | 3.0 | sign **661.5** | **26386.1** |
| ECDSA P-256 | 377.6 | sign **42528.2** | **30259.6** |
| ECDSA P-384 | 55.6 | sign **6358.1** | **3869.3** |
| SM2 sign | 247.0 | sign **29181.9** | **36391.1** |
| Ed25519 | 8802.8 | sign **47364.9** | **12919.3** |
| ECDH P-256 | — | agree **26613.1** | — |
| ECDH P-384 | — | agree **3282.1** | — |
| X25519 | — | agree **15704.4** | — |
| SM2 KAP | — | exchange **12767.8** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差（加速 vs OpenSSL） |
| --- | ---: | ---: | ---: | --- |
| SHA-256 | 1578.2 | 268.0 | SHA-NI **1581.7** | 持平（~1.00×） |
| SHA-512 | **720.0** | 442.0 | BMI2 661.2 | ~1.09×（落后） |
| SHA-384 | **731.0** | 452.8 | BMI2 645.0 | ~1.13×（落后） |
| SHA3-256 | 447.6 | 361.1 | AVX2 **451.4** | 持平（~1.01×） |
| SM3 | 183.9 | 179.1 | BMI2 **321.8** | 超 ~1.75× |
| HMAC-SHA256 | **1586.1** | 272.8 | SHA-NI 1571.7 | 持平（~1.01×） |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | 7465.5 | **8316.7** | 超 OpenSSL ~1.11× |
| AES-128-CBC | **1873.9** | 1835.9 | ~1.02×（略落后） |
| AES-128-CTR | 7117.3 | **8493.7** | 超 OpenSSL ~1.19× |
| AES-128-GCM | **8296.3** | 7099.5 | ~1.17×（落后） |
| AES-192-CTR | 7150.4 | **8502.4** | 超 OpenSSL ~1.19× |
| AES-192-GCM | **8369.9** | 7363.5 | ~1.14×（落后） |
| AES-256-CTR | 6799.4 | **8477.1** | 超 OpenSSL ~1.25× |
| AES-256-GCM | **8345.3** | 6950.4 | ~1.20×（落后） |
| SM4-CBC | 113.2 | **150.7** | 超 OpenSSL ~1.33× |
| SM4-CTR | 118.4 | **819.9** | 超 OpenSSL ~6.92× |
| SM4-GCM | 123.9 | **830.5** | 超 OpenSSL ~6.70× |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **3769.9** | 3592.3 | ~1.05×（略落后） |
| RSA-2048 | verify | 52886.5 | **77013.8** | 超 OpenSSL ~1.46× |
| RSA-3072 | sign | 1351.6 | **1440.3** | 超 OpenSSL ~1.07× |
| RSA-3072 | verify | 27774.5 | **32960.9** | 超 OpenSSL ~1.19× |
| RSA-4096 | sign | **668.4** | 661.5 | 持平（~1.01×） |
| RSA-4096 | verify | 16577.5 | **26386.1** | 超 OpenSSL ~1.59× |
| ECDSA P-256 | sign | 41283.8 | **42528.2** | 超 OpenSSL ~1.03× |
| ECDSA P-256 | verify | 15851.9 | **30259.6** | 超 OpenSSL ~1.91× |
| ECDSA P-384 | sign | 1198.1 | **6358.1** | 超 OpenSSL ~5.31× |
| ECDSA P-384 | verify | 1426.3 | **3869.3** | 超 OpenSSL ~2.71× |
| SM2 | sign | 2762.1 | **29181.9** | 超 OpenSSL ~10.56× |
| SM2 | verify | 3110.3 | **36391.1** | 超 OpenSSL ~11.70× |
| Ed25519 | sign | 28894.9 | **47364.9** | 超 OpenSSL ~1.64× |
| Ed25519 | verify | 10246.9 | **12919.3** | 超 OpenSSL ~1.26× |
| ECDH P-256 | agree | 9676.5 | **26613.1** | 超 OpenSSL ~2.75× |
| ECDH P-384 | agree | 626.7 | **3282.1** | 超 OpenSSL ~5.24× |
| X25519 | agree | **16478.1** | 15704.4 | ~1.05×（略落后） |
| SM2 KAP | exchange | — | **12767.8** | 仅 cryptolib |

---

## 解读要点

1. **SHA3-256 已追平 OpenSSL**：AVX2 Keccak-f[1600] 置换把吞吐从软件 FastLoop 的 361 MiB/s 提升到 451 MiB/s（同口径 ~1.25×），与 OpenSSL 447.6 MiB/s 基本持平。
2. **AES-CTR / ECB 继续领先**：CTR 约 1.19–1.25×、ECB 约 1.11×；VAES 宽计数器与多块流水生效。
3. **AES-GCM 本轮落后 OpenSSL 约 1.14–1.20×**：本轮 OpenSSL 的 EVP GCM 实现明显快于历史记录（8.3–8.4 GiB/s）；需要重新评估 VAES+VPCLMUL 融合窗与 GHASH 调度，后续可继续提速。
4. **AES-CBC** 与 OpenSSL 基本持平（串行依赖限制），可考虑多流并行。
5. **SHA-512/384** 使用 BMI2 汇编，仍落后 OpenSSL 约 9%–13%；后续可评估 AVX2 多块并行压缩。
6. **SM3 / SM4 Ctrl/GCM** 显著领先（SM3 ~1.75×，SM4-CTR/GCM ~6.7–6.9×）。
7. **SM2** 签名/验签因固定基与紧凑域，显著超 OpenSSL（约 10×+）；**RSA verify / ECDH / ECDSA verify** 也明显领先。
8. **RSA-2048 sign 与 X25519** 仍略落后约 5%，是 x86 软件非对称路径的下一批候选优化点。
9. 绝对值受睿频影响，判断优化收益以 **同次成对倍数** 为准。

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
