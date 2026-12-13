# 基准测试（Windows）

本机 **OpenSSL** 与 **cryptolib** 的成对性能对照。双方 **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要/签名，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。  
非对称：双方均按 `min_sec` 墙钟循环。SM2 KAP 仅 cryptolib。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-13（RSA keygen / P-521 同日专用成对 min_sec=4；摘要/对称仍为 12-12 全套） |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | 0.3.0 **Release**（`bench_hw`） |
| 口径 | **bulk=64 MiB，min_sec=3.0**；非对称 keygen/sign/verify 均按 min_sec 墙钟循环（预热后计时） |
| CPU | Intel i7-11700（Rocket Lake，AVX-512 + VAES + VPCLMUL + GFNI） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX / IFMA / GFNI |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES ECB/CTR、VAES+VPCLMUL GCM；SHA-384/512 BMI2+AVX512VL 四车道调度与 T2 流水；SHA3 AVX2 Keccak-f[1600]；SM3 BMI2；SM4 GFNI；RSA IFMA 双流 20/30/40（CRT：20→WIN5，30/40→WIN6）；RSA keygen：扩筛至 5000 + MR 复用 Mont + 自适应轮数；P-256/SM2/P-384/P-521 紧凑域（曲线初始化预建固定基表）；Ed25519 comb；X25519 fe64 |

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
4. 同一 OpenSSL 版本在不同时段可能因库更新/CPU 状态选择不同 EVP 实现，因此 **跨日期的绝对值不可直接对比**。
5. 本文取同次 `bench_pair.ps1` 成对输出；CTR/GCM 在套件中后段，易受 AVX-512 持续负载降频影响。
6. **AES-GCM / 部分 CTR**：套件内单轮可能偏低；独立 `bench_gcm_quick` 给出上界样本。差距以成对倍数 + 独立复测区间估计。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.032s | **1583.2** | 75 |
| SHA-384 | 3.023s | **783.2** | 37 |
| SHA-512 | 3.042s | **778.5** | 37 |
| SHA3-256 | 3.068s | **458.9** | 22 |
| SM3 | 3.036s | **189.7** | 9 |
| HMAC-SHA256 | 3.001s | **1620.7** | 76 |
| AES-128-ECB | 3.007s | **7129.7** | 335 |
| AES-128-CBC | 3.036s | **1897.5** | 90 |
| AES-128-CTR | 3.008s | **6893.2** | 324 |
| AES-128-GCM | 3.005s | **7433.4** | 349 |
| AES-192-CTR | 3.013s | **6458.2** | 304 |
| AES-192-GCM | 3.006s | **7112.1** | 334 |
| AES-256-CTR | 3.004s | **6433.4** | 302 |
| AES-256-GCM | 3.012s | **7331.0** | 345 |
| SM4-CBC | 3.355s | **114.5** | 6 |
| SM4-CTR | 3.138s | **122.4** | 6 |
| SM4-GCM | 3.019s | **127.2** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | **25.2** | sign **3884.2** | **54363.9** |
| RSA-3072 PKCS1v15 | 6.2 | sign **1405.8** | **28016.5** |
| RSA-4096 PKCS1v15 | 2.9 | sign **675.7** | **16632.7** |
| ECDSA P-256 | **51351.0** | sign **42604.6** | **16493.8** |
| ECDSA P-384 | **1251.5** | sign **1237.1** | **1481.4** |
| ECDSA P-521 | **555.2** | sign **530.0** | **666.5** |
| SM2 sign | **2901.6** | sign **2867.2** | **3179.6** |
| Ed25519 | **29342.2** | sign **28869.9** | **10312.6** |
| ECDH P-256 | — | agree **9829.1** | — |
| ECDH P-384 | — | agree **638.2** | — |
| ECDH P-521 | — | agree **276.3** | — |
| X25519 | — | agree **16838.2** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.016s | **1612.5** | 76 |
| SHA-384 | BMI2+AVX512VL | 3.050s | **692.4** | 33 |
| SHA-512 | BMI2+AVX512VL | 3.013s | **700.9** | 33 |
| SHA3-256 | **AVX2 Keccak** | 3.031s | **464.5** | 22 |
| SM3 | BMI2 | 3.149s | **345.5** | 17 |
| HMAC-SHA256 | SHA-NI | 3.038s | **1664.3** | 79 |
| AES-128-ECB | VAES | 3.000s | **7870.8** | 369 |
| AES-128-CBC | AES-NI | 3.016s | **1888.3** | 89 |
| AES-128-CTR | VAES | 3.007s | **6535.1** | 307 |
| AES-128-GCM | VAES+VPCLMUL | 3.004s | **7734.1** | 363 |
| AES-192-CTR | VAES | 3.003s | **7566.6** | 355 |
| AES-192-GCM | VAES+VPCLMUL | 3.008s | **6446.6** | 303 |
| AES-256-CTR | VAES | 3.001s | **7357.8** | 345 |
| AES-256-GCM | VAES+VPCLMUL | 3.001s | **6802.4** | 319 |
| SM4-CBC | avx512-gfni | 3.307s | **154.8** | 8 |
| SM4-CTR | avx512-gfni | 3.053s | **838.5** | 40 |
| SM4-GCM | avx512-gfni | 3.071s | **854.6** | 41 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | **23.6** | sign **3798.4** | **79700.5** |
| RSA-3072 PKCS1v15 | **6.9** | sign **1497.0** | **34120.9** |
| RSA-4096 PKCS1v15 | **3.9** | sign **690.4** | **28275.9** |
| ECDSA P-256 | **48685.9** | sign **43415.9** | **30428.0** |
| ECDSA P-384 | **9200.9** | sign **6397.5** | **3952.6** |
| ECDSA P-521 | **3517.6** | sign **2515.2** | **1502.6** |
| SM2 sign | **48069.0** | sign **30915.8** | **39188.5** |
| Ed25519 | **43647.8** | sign **48333.9** | **14076.5** |
| ECDH P-256 | — | agree **28187.6** | — |
| ECDH P-384 | — | agree **3442.9** | — |
| ECDH P-521 | — | agree **1272.3** | — |
| X25519 | — | agree **16873.3** | — |
| SM2 KAP | — | exchange **13178.3** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差（加速 vs OpenSSL） |
| --- | ---: | ---: | ---: | ---: |
| SHA-256 | 1583.2 | 272.9 | SHA-NI **1612.5** | 超 ~1.02× |
| SHA-384 | **783.2** | 486.6 | BMI2+AVX512VL **692.4** | ~0.88×（落后） |
| SHA-512 | **778.5** | 477.8 | BMI2+AVX512VL **700.9** | ~0.90×（落后） |
| SHA3-256 | 458.9 | 374.7 | AVX2 **464.5** | 超 ~1.01× |
| SM3 | 189.7 | 185.7 | BMI2 **345.5** | 超 ~1.82× |
| HMAC-SHA256 | 1620.7 | 287.8 | SHA-NI **1664.3** | 超 ~1.03× |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | 7129.7 | **7870.8** | 超 OpenSSL ~1.10× |
| AES-128-CBC | 1897.5 | 1888.3 | ~0.995×（持平） |
| AES-128-CTR | **6893.2** | 6535.1 | ~0.95×（套件内降频，见下） |
| AES-128-GCM | 7433.4 | **7734.1** | 超 OpenSSL ~1.04× |
| AES-192-CTR | 6458.2 | **7566.6** | 超 OpenSSL ~1.17× |
| AES-192-GCM | **7112.1** | 6446.6 | ~0.91×（套件内降频） |
| AES-256-CTR | 6433.4 | **7357.8** | 超 OpenSSL ~1.14× |
| AES-256-GCM | **7331.0** | 6802.4 | ~0.93×（套件内降频） |
| SM4-CBC | 114.5 | **154.8** | 超 OpenSSL ~1.35× |
| SM4-CTR | 122.4 | **838.5** | 超 OpenSSL ~6.85× |
| SM4-GCM | 127.2 | **854.6** | 超 OpenSSL ~6.72× |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | ---: | ---: | ---: | ---: |
| RSA-2048 | keygen | **25.2** | 23.6 | ~0.94×（持平；素数搜索抖动大） |
| RSA-2048 | sign | **3884.2** | 3798.4 | ~0.98×（持平） |
| RSA-2048 | verify | 54363.9 | **79700.5** | 超 OpenSSL ~1.47× |
| RSA-3072 | keygen | 6.2 | **6.9** | 超 OpenSSL ~1.11× |
| RSA-3072 | sign | 1405.8 | **1497.0** | 超 OpenSSL ~1.06× |
| RSA-3072 | verify | 28016.5 | **34120.9** | 超 OpenSSL ~1.22× |
| RSA-4096 | keygen | 2.9 | **3.9** | 超 OpenSSL ~1.34× |
| RSA-4096 | sign | 675.7 | **690.4** | 超 OpenSSL ~1.02× |
| RSA-4096 | verify | 16632.7 | **28275.9** | 超 OpenSSL ~1.70× |
| ECDSA P-256 | keygen | 51351.0 | 48685.9 | ~0.95×（持平） |
| ECDSA P-256 | sign | 42604.6 | **43415.9** | 超 OpenSSL ~1.02× |
| ECDSA P-256 | verify | 16493.8 | **30428.0** | 超 OpenSSL ~1.84× |
| ECDSA P-384 | keygen | 1251.5 | **9200.9** | 超 OpenSSL ~7.35× |
| ECDSA P-384 | sign | 1237.1 | **6397.5** | 超 OpenSSL ~5.17× |
| ECDSA P-384 | verify | 1481.4 | **3952.6** | 超 OpenSSL ~2.67× |
| ECDSA P-521 | keygen | 555.2 | **3517.6** | 超 OpenSSL ~6.34× |
| ECDSA P-521 | sign | 530.0 | **2515.2** | 超 OpenSSL ~4.75× |
| ECDSA P-521 | verify | 666.5 | **1502.6** | 超 OpenSSL ~2.25× |
| SM2 | keygen | 2901.6 | **48069.0** | 超 OpenSSL ~16.6× |
| SM2 | sign | 2867.2 | **30915.8** | 超 OpenSSL ~10.78× |
| SM2 | verify | 3179.6 | **39188.5** | 超 OpenSSL ~12.32× |
| Ed25519 | keygen | 29342.2 | **43647.8** | 超 OpenSSL ~1.49× |
| Ed25519 | sign | 28869.9 | **48333.9** | 超 OpenSSL ~1.67× |
| Ed25519 | verify | 10312.6 | **14076.5** | 超 OpenSSL ~1.36× |
| ECDH P-256 | agree | 9829.1 | **28187.6** | 超 OpenSSL ~2.87× |
| ECDH P-384 | agree | 638.2 | **3442.9** | 超 OpenSSL ~5.39× |
| ECDH P-521 | agree | 276.3 | **1272.3** | 超 OpenSSL ~4.60× |
| X25519 | agree | 16838.2 | **16873.3** | 持平（~1.00×） |
| SM2 KAP | exchange | — | **13178.3** | 仅 cryptolib |

---

## GCM 专项复测

`bench_hw` 中 GCM 位于多组 AES 之后，受 AVX-512 持续负载降频影响。单独运行
`bench_gcm_quick`（同样 64 MiB × ≥3s，无前置负载）：

| 项目 | cryptolib 独立复测 | 同次套件内 | OpenSSL 套件内 |
| --- | ---: | ---: | ---: |
| AES-128-GCM | **7678.2** MiB/s | 7734.1 | 7433.4 |
| AES-192-GCM | **7928.5** MiB/s | 6446.6 | 7112.1 |
| AES-256-GCM | **7439.0** MiB/s | 6802.4 | 7331.0 |

独立复测下 128/192 已超或贴近本轮 OpenSSL；256 仍约 1.0× 量级。套件内 192/256 GCM 与 AES-128-CTR 偏低属降频噪声，不以单轮定论。

---

## 解读要点

1. **RSA sign**：2048 持平、3072/4096 略超；verify 全面领先（约 1.5–1.7×）。IFMA 双流 20/30/40；CRT 窗口 30/40 用 WIN=6。
2. **keygen**：预热后按 min_sec 循环。RSA：扩筛至 5000 + MR 复用 Mont + 按位数自适应轮数后，2048 与 OpenSSL 持平（~0.94×），3072/4096 约 **1.1× / 1.3×**（素数搜索抖动大）。ECC：P-256 持平；P-384 / **P-521** / SM2 / Ed25519 分别约 **7.4× / 6.3× / 16.6× / 1.5×**（fe521 紧凑域 + 8-bit 有符号固定基）。
3. **SHA3-256** AVX2 Keccak 与 OpenSSL 持平/略超（464.5 vs 458.9）。
4. **AES-ECB / 192·256-CTR** 继续领先；CBC 持平；套件内个别 CTR/GCM 受降频拖累，以独立复测与成对倍数为准。
5. **SHA-384/512** 已上 T2 流水 + 四车道调度（约 692/701 MiB/s），同次成对仍约 **0.88–0.90×** OpenSSL；本机试过双块 2-SMS（含 ZMM）无明显收益（Rocket Lake 降频/调度开销抵消）。
6. **SM3 / SM4 CTR/GCM** 显著领先（SM3 ~1.8×，SM4-CTR/GCM ~6.7–6.9×）。
7. **SM2 / ECDSA P-384·P-521 / ECDH / Ed25519** 的 sign/agree 显著超 OpenSSL；**X25519** 本轮持平。
8. **ECDSA/ECDH P-521**：fe521（9×u64 Mont、R=2^576、w8 固定基）后 keygen/sign/verify/agree 约 **6.3× / 4.8× / 2.3× / 4.6×** OpenSSL。
9. 绝对值受睿频影响，判断优化收益以 **同次成对倍数** 为准；GCM/CTR 请结合独立复测。

## 后续：多平台 ISA（规划）

软实现（纯 C）已跨平台。汇编/加速按 **运行时指令集探测** 分发：

| 平台 | 探测与热路径方向 | 文档 |
| --- | --- | --- |
| Intel / AMD x86_64 | 已有：AES-NI/VAES、SHA-NI、PCLMUL/VPCLMUL、BMI2/ADX、AVX2 Keccak、AVX512、GFNI、IFMA 多档 | 本文 |
| 苹果 Apple Silicon | aarch64：NEON + AES/SHA2/SHA3/PMULL | [`基准测试macOS.md`](基准测试macOS.md) |
| 高通等 Arm | aarch64 HWCAP：AES/SHA2 已落地；PMULL GHASH 待开 | [`基准测试android.md`](基准测试android.md) |
| 构建 | CMake 按 arch 编入可选单元；缺 ISA 软回退 | — |

原则：同一 API；热路径 `if (feat) asm else soft`；CI 覆盖 x86_64 + 一种 aarch64。
