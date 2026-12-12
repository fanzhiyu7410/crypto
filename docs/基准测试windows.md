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
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX / IFMA / GFNI |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES ECB/CTR/GCM；SHA-512/384 BMI2；SHA3 Keccak FastLoop；SM3 BMI2；SM4 GFNI；RSA IFMA 双流 20/30/40；P-256/SM2/P-384 紧凑域；Ed25519 comb；X25519 fe64 |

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

1. **只信同次成对倍数**；绝对值随睿频/温度波动。
2. **必须空载**：IFMA / AVX-512（含 VAES GCM）对 CPU 争用与降频敏感。
3. 非对称与摘要/对称一样按 `min_sec` 墙钟计时。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.009s | **1595.0** | 75 |
| SHA-512 | 3.068s | **750.9** | 36 |
| SHA-384 | 3.093s | **724.2** | 35 |
| SHA3-256 | 3.036s | **463.8** | 22 |
| SM3 | 3.024s | **190.5** | 9 |
| HMAC-SHA256 | 3.036s | **1602.3** | 76 |
| AES-128-ECB | 3.007s | **6938.8** | 326 |
| AES-128-CBC | 3.012s | **1933.4** | 91 |
| AES-128-CTR | 3.004s | **5901.3** | 277 |
| AES-128-GCM | 3.005s | **7326.7** | 344 |
| AES-192-CTR | 3.007s | **6023.8** | 283 |
| AES-192-GCM | 3.004s | **7351.1** | 345 |
| AES-256-CTR | 3.002s | **5286.9** | 248 |
| AES-256-GCM | 3.001s | **6547.0** | 307 |
| SM4-CBC | 3.305s | **116.2** | 6 |
| SM4-CTR | 3.158s | **121.6** | 6 |
| SM4-GCM | 3.002s | **127.9** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 38.3 | sign **3725.7** | **53940.1** |
| RSA-3072 PKCS1v15 | 13.5 | sign **1373.5** | **27917.2** |
| RSA-4096 PKCS1v15 | 2.7 | sign **677.0** | **17163.2** |
| ECDSA P-256 | 5701.3 | sign **41990.5** | **16225.4** |
| ECDSA P-384 | 1319.6 | sign **1242.2** | **1447.4** |
| SM2 sign | 2656.0 | sign **2805.0** | **3210.1** |
| Ed25519 | 11402.5 | sign **29709.3** | **10646.3** |
| ECDH P-256 | — | agree **10065.3** | — |
| ECDH P-384 | — | agree **641.9** | — |
| X25519 | — | agree **17164.1** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.012s | **1636.1** | 77 |
| SHA-512 | BMI2 | 3.038s | **674.2** | 32 |
| SHA-384 | BMI2 | 3.005s | **681.5** | 32 |
| SHA3-256 | Keccak FastLoop | 3.020s | **360.3** | 17 |
| SM3 | BMI2 | 3.155s | **324.6** | 16 |
| HMAC-SHA256 | SHA-NI | 3.012s | **1636.3** | 77 |
| AES-128-ECB | VAES | 3.010s | **7442.6** | 350 |
| AES-128-CBC | AES-NI | 3.027s | **1902.8** | 90 |
| AES-128-CTR | VAES | 3.006s | **9263.0** | 435 |
| AES-128-GCM | VAES+VPCLMUL | 3.001s | **7614.0** | 357 |
| AES-192-CTR | VAES | 3.004s | **9202.4** | 432 |
| AES-192-GCM | VAES+VPCLMUL | 3.006s | **7749.4** | 364 |
| AES-256-CTR | VAES | 3.001s | **9233.0** | 433 |
| AES-256-GCM | VAES+VPCLMUL | 3.002s | **7334.4** | 344 |
| SM4-CBC | avx512-gfni | 3.254s | **157.4** | 8 |
| SM4-CTR | avx512-gfni | 3.056s | **816.6** | 39 |
| SM4-GCM | avx512-gfni | 3.037s | **864.0** | 41 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 29.0 | sign **3700.4** | **81589.5** |
| RSA-3072 PKCS1v15 | 16.6 | sign **1450.0** | **34274.1** |
| RSA-4096 PKCS1v15 | 3.1 | sign **659.4** | **27855.3** |
| ECDSA P-256 | 369.9 | sign **44095.2** | **31443.4** |
| ECDSA P-384 | 63.3 | sign **6685.7** | **4057.3** |
| SM2 sign | 379.4 | sign **31273.5** | **37699.8** |
| Ed25519 | 8431.7 | sign **48005.7** | **13075.3** |
| ECDH P-256 | — | agree **25740.9** | — |
| ECDH P-384 | — | agree **3163.2** | — |
| X25519 | — | agree **16263.3** | — |
| SM2 KAP | — | exchange **12510.2** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差（加速 vs OpenSSL） |
| --- | ---: | ---: | ---: | --- |
| SHA-256 | 1595.0 | 276.8 | SHA-NI **1636.1** | 超 ~1.03× |
| SHA-512 | **750.9** | 464.4 | BMI2 674.2 | ~1.11×（落后） |
| SHA-384 | **724.2** | 466.6 | BMI2 681.5 | ~1.06×（落后） |
| SHA3-256 | **463.8** | 360.3 | FastLoop | ~1.29×（落后） |
| SM3 | 190.5 | 182.0 | BMI2 **324.6** | 超 ~1.70× |
| HMAC-SHA256 | 1602.3 | 283.5 | SHA-NI **1636.3** | 超 ~1.02× |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | 6938.8 | **7442.6** | 超 OpenSSL ~1.07× |
| AES-128-CBC | **1933.4** | 1902.8 | ~1.02×（略落后） |
| AES-128-CTR | 5901.3 | **9263.0** | 超 OpenSSL ~1.57× |
| AES-128-GCM | 7326.7 | **7614.0** | 超 OpenSSL ~1.04× |
| AES-192-CTR | 6023.8 | **9202.4** | 超 OpenSSL ~1.53× |
| AES-192-GCM | 7351.1 | **7749.4** | 超 OpenSSL ~1.05× |
| AES-256-CTR | 5286.9 | **9233.0** | 超 OpenSSL ~1.75× |
| AES-256-GCM | 6547.0 | **7334.4** | 超 OpenSSL ~1.12× |
| SM4-CBC | 116.2 | **157.4** | 超 OpenSSL ~1.35× |
| SM4-CTR | 121.6 | **816.6** | 超 OpenSSL ~6.72× |
| SM4-GCM | 127.9 | **864.0** | 超 OpenSSL ~6.76× |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | 3725.7 | **3700.4** | 持平（噪声内） |
| RSA-2048 | verify | 53940.1 | **81589.5** | 超 OpenSSL ~1.51× |
| RSA-3072 | sign | 1373.5 | **1450.0** | 超 OpenSSL ~1.06× |
| RSA-3072 | verify | 27917.2 | **34274.1** | 超 OpenSSL ~1.23× |
| RSA-4096 | sign | **677.0** | 659.4 | ~1.03×（略落后） |
| RSA-4096 | verify | 17163.2 | **27855.3** | 超 OpenSSL ~1.62× |
| ECDSA P-256 | sign | 41990.5 | **44095.2** | 超 OpenSSL ~1.05× |
| ECDSA P-256 | verify | 16225.4 | **31443.4** | 超 OpenSSL ~1.94× |
| ECDSA P-384 | sign | 1242.2 | **6685.7** | 超 OpenSSL ~5.38× |
| ECDSA P-384 | verify | 1447.4 | **4057.3** | 超 OpenSSL ~2.80× |
| SM2 | sign | 2805.0 | **31273.5** | 超 OpenSSL ~11.15× |
| SM2 | verify | 3210.1 | **37699.8** | 超 OpenSSL ~11.74× |
| Ed25519 | sign | 29709.3 | **48005.7** | 超 OpenSSL ~1.62× |
| Ed25519 | verify | 10646.3 | **13075.3** | 超 OpenSSL ~1.23× |
| ECDH P-256 | agree | 10065.3 | **25740.9** | 超 OpenSSL ~2.56× |
| ECDH P-384 | agree | 641.9 | **3163.2** | 超 OpenSSL ~4.93× |
| X25519 | agree | **17164.1** | 16263.3 | ~1.06×（略落后） |
| SM2 KAP | exchange | — | **12510.2** | 仅 cryptolib |

---

## 解读要点

1. **AES-CTR/GCM 已全面反超 OpenSSL**：CTR 约 1.5–1.75×，GCM 约 1.04–1.12×；VAES 宽计数器、256/512B 融合窗、Karatsuba GHASH 与预计算 H 因子共同生效。
2. **AES-CBC** 仍与 OpenSSL 基本持平（串行依赖限制），后续可考虑多流并行或指令级交错。
3. **SHA-512/384** 使用 BMI2 汇编，仍约落后 OpenSSL 6%–11%；后续可评估 AVX2/AVX512 多块并行压缩。
4. **SHA3-256** 采用 Keccak FastLoop，约落后 OpenSSL 29%；后续可考虑 AVX2 置换。
5. **SM2** 签名/验签因固定基与紧凑域，显著超 OpenSSL（约 11×）。
6. **RSA IFMA**：CRT 双流 20/30/40 + almost Mont + 自适应窗；3072/4096 verify 明显超，sign 与 OpenSSL 基本持平。
7. **P-384 fe384 / Ed25519 comb / X25519 fe64** 均已落地；X25519 与 OpenSSL 差距缩小到约 6%。
8. 绝对值受睿频影响，判断优化收益以 **同次成对倍数** 为准。

---

## 后续：多平台 ISA（规划）

软实现（纯 C）已跨平台。汇编/加速按 **运行时指令集探测** 分发：

| 平台 | 探测与热路径方向 | 文档 |
| --- | --- | --- |
| Intel / AMD x86_64 | 已有：AES-NI/VAES、SHA-NI、PCLMUL/VPCLMUL、BMI2/ADX、AVX2/AVX512、GFNI、IFMA 多档；SHA3 可加 AVX2 Keccak | 本文 |
| 苹果 Apple Silicon | aarch64：NEON + AES/SHA2/SHA3/PMULL | [`基准测试macOS.md`](基准测试macOS.md) |
| 高通等 Arm | 同 aarch64；按 HWCAP 选择 | [`基准测试android.md`](基准测试android.md) |
| 构建 | CMake 按 arch 编入可选单元；缺 ISA 软回退 | — |

原则：同一 API；热路径 `if (feat) asm else soft`；CI 覆盖 x86_64 + 一种 aarch64。
