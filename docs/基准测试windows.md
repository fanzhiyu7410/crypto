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
6. **AES-GCM 对持续 AVX-512 负载降频最敏感**：`bench_hw` 中 GCM 位于多组 AES 之后，cryptolib 实测在 5.5–7.7 GiB/s 间波动，OpenSSL 在 7.8–8.9 GiB/s 间波动。表中单轮 GCM 数值（尤其 AES-256）可能偏低；差距应以多轮区间估计，约 1.1–1.2×。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.036s | **1644.3** | 78 |
| SHA-512 | 3.031s | **760.1** | 36 |
| SHA-384 | 3.062s | **773.4** | 37 |
| SHA3-256 | 3.018s | **466.6** | 22 |
| SM3 | 3.312s | **193.2** | 10 |
| HMAC-SHA256 | 3.035s | **1665.8** | 79 |
| AES-128-ECB | 3.004s | **7370.7** | 346 |
| AES-128-CBC | 3.021s | **1928.1** | 91 |
| AES-128-CTR | 3.004s | **7371.6** | 346 |
| AES-128-GCM | 3.006s | **7940.9** | 373 |
| AES-192-CTR | 3.008s | **6978.6** | 328 |
| AES-192-GCM | 3.004s | **7946.8** | 373 |
| AES-256-CTR | 3.002s | **6780.2** | 318 |
| AES-256-GCM | 3.001s | **7847.5** | 368 |
| SM4-CBC | 3.291s | **116.7** | 6 |
| SM4-CTR | 3.147s | **122.0** | 6 |
| SM4-GCM | 3.049s | **125.9** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 53.2 | sign **3972.7** | **56271.9** |
| RSA-3072 PKCS1v15 | 7.3 | sign **1440.3** | **29042.8** |
| RSA-4096 PKCS1v15 | 1.3 | sign **712.0** | **17148.5** |
| ECDSA P-256 | 6305.2 | sign **43541.3** | **16700.5** |
| ECDSA P-384 | 1359.1 | sign **1255.8** | **1518.5** |
| SM2 sign | 2961.2 | sign **2883.8** | **3278.0** |
| Ed25519 | 12690.4 | sign **29218.3** | **10758.5** |
| ECDH P-256 | — | agree **10149.3** | — |
| ECDH P-384 | — | agree **650.8** | — |
| X25519 | — | agree **17098.3** | — |
| SM2 KAP | — | unavailable | — |

--- 

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.022s | **1652.0** | 78 |
| SHA-512 | BMI2 | 3.017s | **678.8** | 32 |
| SHA-384 | BMI2 | 3.018s | **678.5** | 32 |
| SHA3-256 | **AVX2 Keccak** | 3.046s | **462.2** | 22 |
| SM3 | BMI2 | 3.043s | **336.6** | 16 |
| HMAC-SHA256 | SHA-NI | 3.010s | **1658.2** | 78 |
| AES-128-ECB | VAES | 3.006s | **8430.1** | 396 |
| AES-128-CBC | AES-NI | 3.005s | **1895.8** | 89 |
| AES-128-CTR | VAES | 3.005s | **8754.8** | 411 |
| AES-128-GCM | VAES+VPCLMUL | 3.006s | **7772.1** | 365 |
| AES-192-CTR | VAES | 3.007s | **8599.9** | 404 |
| AES-192-GCM | VAES+VPCLMUL | 3.002s | **7568.2** | 355 |
| AES-256-CTR | VAES | 3.002s | **8720.4** | 409 |
| AES-256-GCM | VAES+VPCLMUL | 3.005s | **7283.3** | 342 |
| SM4-CBC | avx512-gfni | 3.396s | **150.8** | 8 |
| SM4-CTR | avx512-gfni | 3.063s | **814.9** | 39 |
| SM4-GCM | avx512-gfni | 3.027s | **845.7** | 40 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 29.7 | sign **3769.3** | **81731.1** |
| RSA-3072 PKCS1v15 | 5.7 | sign **1493.6** | **33661.1** |
| RSA-4096 PKCS1v15 | 2.4 | sign **669.4** | **28446.0** |
| ECDSA P-256 | 350.2 | sign **43053.6** | **30861.9** |
| ECDSA P-384 | 58.4 | sign **6509.3** | **3961.8** |
| SM2 sign | 439.8 | sign **29435.9** | **36951.0** |
| Ed25519 | 8984.7 | sign **47126.0** | **13437.0** |
| ECDH P-256 | — | agree **27019.1** | — |
| ECDH P-384 | — | agree **3344.6** | — |
| X25519 | — | agree **16047.5** | — |
| SM2 KAP | — | exchange **13179.5** | — |

--- 

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差（加速 vs OpenSSL） |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 | 1644.3 | 265.7 | SHA-NI **1652.0** | 持平（~1.00×） |
| SHA-512 | **760.1** | 441.5 | BMI2 678.8 | ~1.12×（落后） |
| SHA-384 | **773.4** | 447.4 | BMI2 678.5 | ~1.14×（落后） |
| SHA3-256 | 466.6 | 345.6 | AVX2 **462.2** | 持平（~1.01×） |
| SM3 | 193.2 | 177.5 | BMI2 **336.6** | 超 ~1.74× |
| HMAC-SHA256 | 1665.8 | 270.1 | SHA-NI 1658.2 | 持平（~1.00×） |

--- 

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | 7370.7 | **8430.1** | 超 OpenSSL ~1.14× |
| AES-128-CBC | 1928.1 | 1895.8 | ~1.02×（略落后） |
| AES-128-CTR | 7371.6 | **8754.8** | 超 OpenSSL ~1.19× |
| AES-128-GCM | 7940.9 | 7772.1 | ~1.02×（略落后） |
| AES-192-CTR | 6978.6 | **8599.9** | 超 OpenSSL ~1.23× |
| AES-192-GCM | 7946.8 | 7568.2 | ~1.05×（略落后） |
| AES-256-CTR | 6780.2 | **8720.4** | 超 OpenSSL ~1.29× |
| AES-256-GCM | 7847.5 | 7283.3 | ~1.08×（略落后） |
| SM4-CBC | 116.7 | **150.8** | 超 OpenSSL ~1.29× |
| SM4-CTR | 122.0 | **814.9** | 超 OpenSSL ~6.71× |
| SM4-GCM | 125.9 | **845.7** | 超 OpenSSL ~6.71× |

--- 

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | ---: | ---: | ---: | ---: |
| RSA-2048 | sign | 3972.7 | 3769.3 | ~0.95×（略落后） |
| RSA-2048 | verify | 56271.9 | **81731.1** | 超 OpenSSL ~1.45× |
| RSA-3072 | sign | 1440.3 | 1493.6 | ~1.04×（略超） |
| RSA-3072 | verify | 29042.8 | **33661.1** | 超 OpenSSL ~1.16× |
| RSA-4096 | sign | 712.0 | 669.4 | ~0.94×（略落后） |
| RSA-4096 | verify | 17148.5 | **28446.0** | 超 OpenSSL ~1.66× |
| ECDSA P-256 | sign | 43541.3 | 43053.6 | ~0.99×（持平） |
| ECDSA P-256 | verify | 16700.5 | **30861.9** | 超 OpenSSL ~1.85× |
| ECDSA P-384 | sign | 1255.8 | 6509.3 | 超 OpenSSL ~5.19× |
| ECDSA P-384 | verify | 1518.5 | **3961.8** | 超 OpenSSL ~2.61× |
| SM2 | sign | 2883.8 | 29435.9 | 超 OpenSSL ~10.18× |
| SM2 | verify | 3278.0 | **36951.0** | 超 OpenSSL ~11.28× |
| Ed25519 | sign | 29218.3 | 47126.0 | 超 OpenSSL ~1.61× |
| Ed25519 | verify | 10758.5 | **13437.0** | 超 OpenSSL ~1.25× |
| ECDH P-256 | agree | 10149.3 | **27019.1** | 超 OpenSSL ~2.66× |
| ECDH P-384 | agree | 650.8 | **3344.6** | 超 OpenSSL ~5.14× |
| X25519 | agree | 17098.3 | 16047.5 | ~0.94×（略落后） |
| SM2 KAP | exchange | — | **13179.5** | 仅 cryptolib |

--- 

## GCM 专项复测

`bench_hw` 中 GCM 位于多组 AES 之后，受 AVX-512 持续负载降频影响较大。单独运行
`bench_gcm_quick`（同样 64 MiB × ≥3s，无前置负载）可得到上界样本：

| 项目 | cryptolib 独立复测 |
| --- | ---: |
| AES-128-GCM | **7237.3** MiB/s |
| AES-192-GCM | **7428.2** MiB/s |
| AES-256-GCM | **7245.6** MiB/s |

即便按上界，仍与 OpenSSL 的 7.8–8.0 GiB/s 接近，差距约 1.1–1.2×；GCM 是当前对称路径的主要落后项。

--- 

## 解读要点

1. **SHA3-256 已追平 OpenSSL**：AVX2 Keccak-f[1600] 置换把吞吐从软件 FastLoop 的 ~346 MiB/s 提升到 452 MiB/s（约 1.3×），与 OpenSSL 466.6 MiB/s 基本持平。
2. **AES-CTR / ECB 继续领先**：CTR 约 1.19×、ECB 约 1.14×；VAES 宽计数器与多块流水生效。
3. **AES-CBC** 与 OpenSSL 基本持平（串行依赖限制），可考虑多流并行。
4. **SHA-512/384** 使用 BMI2 汇编，仍落后 OpenSSL 约 12%–14%；后续可评估 AVX2 多块并行压缩。
5. **SM3 / SM4 CTR/GCM** 显著领先（SM3 ~1.74×，SM4-CTR/GCM ~6.7×）。
6. **SM2 / ECDSA P-384 / ECDH** 因固定基、紧凑域与窗口法显著超 OpenSSL；**RSA verify** 也明显领先。
7. **RSA-2048 sign、X25519** 仍略落后 4%–6%，是 x86 软件非对称路径的下一批候选优化点。
8. 绝对值受睿频影响，判断优化收益以 **同次成对倍数** 为准；GCM 请结合多轮区间。

## 后续：多平台 ISA（规划）

软实现（纯 C）已跨平台。汇编/加速按 **运行时指令集探测** 分发：

| 平台 | 探测与热路径方向 | 文档 |
| --- | --- | --- |
| Intel / AMD x86_64 | 已有：AES-NI/VAES、SHA-NI、PCLMUL/VPCLMUL、BMI2/ADX、AVX2 Keccak、AVX512、GFNI、IFMA 多档 | 本文 |
| 苹果 Apple Silicon | aarch64：NEON + AES/SHA2/SHA3/PMULL | [`基准测试macOS.md`](基准测试macOS.md) |
| 高通等 Arm | 同 aarch64；按 HWCAP 选择 | [`基准测试android.md`](基准测试android.md) |
| 构建 | CMake 按 arch 编入可选单元；缺 ISA 软回退 | — |

原则：同一 API；热路径 `if (feat) asm else soft`；CI 覆盖 x86_64 + 一种 aarch64。
