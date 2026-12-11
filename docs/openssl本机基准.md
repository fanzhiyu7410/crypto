# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要/签名，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。  
非对称：双方均按 `min_sec` 墙钟循环（旧版固定 20 ops 会放大 OpenSSL 短时睿频，且易被整机负载污染）。  
SM2 KAP 仅 cryptolib（上游 OpenSSL 无 GM/T KAP API）。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-11 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw`（含 IFMA 提前算优化） |
| 口径 | **bulk=64 MiB，min_sec=3.0**（同次成对；非对称同 min_sec） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX / IFMA |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES+VPCLMUL；SM3/SM4 asm；RSA 1024 IFMA（u/q 提前算）；Fe256；fe51 |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3` | 同左 |
| 对称 / 摘要 | 连续 Update ≥min_sec | 同 |
| 非对称 | sign/verify/agree ≥min_sec | 同 |

```powershell
# 务必空载（勿与 HandBrake 等抢 CPU）；AVX512-IFMA 路径对争用更敏感
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
.\tools\bench_pair.ps1
# 跑完后务必更新本文件
```

---

## 抖动说明（必读）

1. **只信同次成对倍数**；绝对值随睿频/温度波动。
2. **必须空载**：整机半速时 cryptolib IFMA 可被拖到 ~2000 ops/s，而 OpenSSL 标量路径掉得少，比值可虚高到 ~2×。
3. **禁止短 burst**：固定 20 次 RSA 会让 OpenSSL 吃短时睿频（约 +10%），cryptolib 几乎不变。现双方均 ≥min_sec。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.014s | **1614.0** | 76 |
| SHA-512 | 3.079s | **790.0** | 38 |
| SM3 | 3.219s | **198.8** | 10 |
| HMAC-SHA256 | 3.016s | **1655.1** | 78 |
| AES-128-ECB | 3.001s | **5864.7** | 275 |
| AES-128-CBC | 3.001s | **1941.0** | 91 |
| AES-128-CTR | 3.005s | **6899.5** | 324 |
| AES-128-GCM | 3.004s | **7541.7** | 354 |
| AES-256-GCM | 3.004s | **7990.6** | 375 |
| SM4-CBC | 3.247s | **118.2** | 6 |
| SM4-CTR | 3.025s | **126.9** | 6 |

### 非对称（ops/s，≥3s 墙钟）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 16.3 | sign **4065.3** | **56993.1** |
| ECDSA P-256 | 5211.0 | sign **44223.2** | **16858.5** |
| SM2 sign | 2066.5 | sign **2816.2** | **3237.2** |
| Ed25519 | 12062.7 | sign **30298.2** | **10321.5** |
| ECDH P-256 | — | agree **10091.7** | — |
| X25519 | — | agree **17206.5** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.040s | **1663.3** | 79 |
| SHA-512 | BMI2 | 3.049s | **545.7** | 26 |
| SM3 | BMI2 | 3.003s | **277.0** | 13 |
| HMAC-SHA256 | SHA-NI | 3.023s | **1651.3** | 78 |
| AES-128-ECB | AES-NI | 3.001s | **6654.4** | 312 |
| AES-128-CBC | AES-NI | 3.020s | **1886.0** | 89 |
| AES-128-CTR | VAES | 3.003s | **5094.1** | 239 |
| AES-128-GCM | VAES+VPCLMUL | 3.011s | **4888.6** | 230 |
| AES-256-GCM | VAES+VPCLMUL | 3.003s | **4177.7** | 196 |
| SM4-CBC | x64 T | 3.261s | **157.0** | 8 |
| SM4-CTR | x64 T | 3.176s | **342.6** | 17 |
| SM4-GCM | x64 T | 3.034s | **316.4** | 15 |

### 非对称（ops/s，≥3s 墙钟）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 38.5 | sign **3877.1** | **57734.0** |
| ECDSA P-256 | 342.1 | sign **37231.2** | **29763.3** |
| SM2 sign | 435.8 | sign **22558.0** | **33191.9** |
| Ed25519 | 15337.4 | sign **19128.0** | **9641.7** |
| ECDH P-256 | — | agree **27480.1** | — |
| X25519 | — | agree **12472.1** | — |
| SM2 KAP | — | exchange **1429.9** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 1614.0 | 283.5 | SHA-NI **1663.3** |
| SHA-512 | **790.0** | 471.0 | BMI2 545.7 |
| SM3 | 198.8 | 189.5 | BMI2 **277.0** |
| HMAC-SHA256 | **1655.1** | 281.8 | SHA-NI 1651.3 |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | 5864.7 | **6654.4** | 超 OpenSSL |
| AES-128-CBC | **1941.0** | 1886.0 | ~1.03× |
| AES-128-CTR | **6899.5** | 5094.1 | ~1.35× |
| AES-128-GCM | **7541.7** | 4888.6 | ~1.54× |
| AES-256-GCM | **7990.6** | 4177.7 | ~1.91× |
| SM4-CBC | 118.2 | **157.0** | 超 OpenSSL |
| SM4-CTR | 126.9 | **342.6** | 超 OpenSSL |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **4065.3** | 3877.1 | ~1.05× |
| RSA-2048 | verify | 56993.1 | **57734.0** | 超 OpenSSL |
| ECDSA P-256 | sign | **44223.2** | 37231.2 | ~1.19× |
| ECDSA P-256 | verify | 16858.5 | **29763.3** | 超 OpenSSL ~1.77× |
| SM2 | sign | 2816.2 | **22558.0** | 超 OpenSSL |
| SM2 | verify | 3237.2 | **33191.9** | 超 OpenSSL |
| Ed25519 | sign | **30298.2** | 19128.0 | ~1.58× |
| Ed25519 | verify | **10321.5** | 9641.7 | ~1.07× |
| ECDH P-256 | agree | 10091.7 | **27480.1** | 超 OpenSSL ~2.72× |
| X25519 | agree | **17206.5** | 12472.1 | ~1.38× |
| SM2 KAP | exchange | — | **1429.9** | 仅 cryptolib |

---

## 解读要点

1. **RSA sign ~1.05×**（3877 vs 4065）：空载 + ≥3s 墙钟下与 OpenSSL 基本持平；旧文档 ~2.1× 为争用/短 burst 伪影。
2. **RSA verify、ECDSA verify、ECDH、SM2、SM4、AES-128-ECB** 本趟超过或接近 OpenSSL。
3. 方法：`bench_hw` / `bench_openssl` 非对称与摘要/对称一样按 `min_sec` 跑。
4. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。
