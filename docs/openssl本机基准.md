# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。  
非对称：双方同 ops 数（keygen / sign / verify / agree）；SM2 KAP 仅 cryptolib（上游 OpenSSL 无 GM/T KAP API）。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-11 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw` |
| 口径 | **bulk=64 MiB，min_sec=3.0**（同次成对） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES+VPCLMUL；SM3/SM4 asm；RSA Mont 缓存+e=65537+4×64 CIOS；**P-256/SM2 Fe256**（ADX Mont，**4 齿 comb + 混合加点**，阶域紧凑逆元）；Ed25519/X25519 **fe51** |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3`（块字节，最短秒；默认同此） | 同左 |
| 对称计时 | init/密钥一次 → 连续 `EncryptUpdate` 至 ≥min_sec | 同：连续 `crypto_cipher_update` |
| 非对称 | EVP（RSA/ECDSA/SM2/Ed25519/ECDH/X25519） | Fe256 comb / 阶逆元 / mont / fe51 |
| 校验 | 每次 Update 要求 `outl == bulk` | 每次要求 `written == bulk` |
| 填充 | ECB/CTR/GCM 关 PKCS；CBC 用 PKCS7 | 与上对齐 |

```powershell
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
$env:OPENSSL_ROOT_DIR = "$env:CONDA_PREFIX\Library"   # 若需要
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target bench_hw bench_openssl
.\build\examples\bench_openssl.exe 67108864 3 | Tee-Object build\bench_openssl_out.txt
.\build\examples\bench_hw.exe 67108864 3 | Tee-Object build\bench_out.txt
# 或: .\tools\bench_pair.ps1
# 跑完后务必更新本文件数字（同次成对快照）
```

本机 `openssl speed -evp aes-128-gcm -elapsed -seconds 3` 在 **16 KiB** 块约 **12 GB/s**；本表用 **64 MiB** 连续流，更偏大块/缓存压力，绝对值会低于 speed 小块峰值，但双端同口径可比。

---

## 抖动说明（必读）

即便已改为 ≥3s 墙钟，**绝对值仍会大幅波动**（睿频 / 温度 / 前序用例把机器烤热）。本趟双方摘要/对称绝对值偏低（热机），**只信同次倍数**。

因此：

- 表中数字只代表**同次成对**快照，**不要跨次、跨文档比绝对值**。
- 比相对倍数时，只用同一次 `bench_pair` 输出；看 `(iters=N)` 与秒数是否 ≥ `min_sec`。
- 旧口径「固定 rounds、总时长 0.1–0.2s」更不可信，已废弃。
- **每次跑完基准都要重填本文件**（含 OpenSSL + cryptolib 原始表与对照表）。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

来源：`build/bench_openssl_out.txt`（OpenSSL 3.5.9）。

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.024s | **719.6** | 34 |
| SHA-512 | 3.027s | **317.1** | 15 |
| SM3 | 3.452s | **74.2** | 4 |
| HMAC-SHA256 | 3.006s | **681.4** | 32 |
| AES-128-ECB | 3.007s | **2319.6** | 109 |
| AES-128-CBC | 3.048s | **1049.9** | 50 |
| AES-128-CTR | 3.010s | **2041.2** | 96 |
| AES-128-GCM | 3.015s | **2419.6** | 114 |
| AES-256-GCM | 3.010s | **2551.6** | 120 |
| SM4-CBC | 3.113s | **61.7** | 3 |
| SM4-CTR | 3.066s | **62.6** | 3 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 8.9 | sign **1518.0** | **28835.1** |
| ECDSA P-256 | 2865.3 | sign **17554.3** | **6643.5** |
| SM2 sign | 906.5 | sign **777.4** | **929.5** |
| Ed25519 | 4814.6 | sign **9551.7** | **3514.1** |
| ECDH P-256 | — | agree **4177.0** | — |
| X25519 | — | agree **6323.9** | — |
| SM2 KAP (A+B) | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

来源：`build/bench_out.txt`。下列为加速路径（无加速则取 software）。

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.045s | **693.6** | 33 |
| SHA-512 | BMI2 | 3.346s | **172.1** | 9 |
| SM3 | BMI2 | 3.219s | **99.4** | 5 |
| HMAC-SHA256 | SHA-NI | 3.010s | **680.4** | 32 |
| AES-128-ECB | AES-NI | 3.024s | **2010.4** | 95 |
| AES-128-CBC | AES-NI | 3.056s | **900.6** | 43 |
| AES-128-CTR | VAES | 3.012s | **1848.9** | 87 |
| AES-128-GCM | VAES+VPCLMUL | 3.037s | **1643.8** | 78 |
| AES-256-GCM | VAES+VPCLMUL | 3.002s | **1556.1** | 73 |
| SM4-CBC | x64 T | 3.225s | **79.4** | 4 |
| SM4-CTR | x64 T | 3.342s | **114.9** | 6 |
| SM4-GCM | x64 T | 3.528s | **127.0** | 7 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 2.0 | sign **351.7** | **11846.2** |
| ECDSA P-256 | 588.7 | sign **6260.5** | **2068.1** |
| SM2 sign | 9813.5 | sign **4479.1** | **2480.6** |
| Ed25519 | 6261.7 | sign **7521.7** | **3765.8** |
| ECDH P-256 | — | agree **1463.9** | — |
| X25519 | — | agree **4424.8** | — |
| SM2 KAP (A+B) | — | exchange **454.9** | — |

---

## 摘要 / MAC 对照（MiB/s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | **719.6** | 110.2 | SHA-NI 693.6 |
| SHA-512 | **317.1** | 165.9 | BMI2 172.1 |
| SM3 | 74.2 | 84.6 | BMI2 **99.4** |
| HMAC-SHA256 | **681.4** | 113.7 | SHA-NI 680.4 |

---

## 对称对照（MiB/s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | --- |
| AES-128-ECB | **2319.6** | 141.4 | AES-NI 2010.4 | ~1.15× |
| AES-128-CBC | **1049.9** | 123.9 | AES-NI 900.6 | ~1.17× |
| AES-128-CTR | **2041.2** | 120.0 | VAES 1848.9 | ~1.10× |
| AES-128-GCM | **2419.6** | 86.0 | VAES+VPCLMUL 1643.8 | ~1.47× |
| AES-256-GCM | **2551.6** | 66.4 | VAES+VPCLMUL 1556.1 | ~1.64× |
| SM4-CBC | 61.7 | 49.5 | x64 T **79.4** | 超 OpenSSL |
| SM4-CTR | 62.6 | 48.7 | x64 T **114.9** | 超 OpenSSL |
| SM4-GCM | — | 40.1 | x64 T **127.0** | — |

---

## 非对称对照（ops/s，同次成对）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **1518.0** | 351.7 | ~4.3× |
| RSA-2048 | verify | **28835.1** | 11846.2 | ~2.4× |
| ECDSA P-256 | sign | **17554.3** | **6260.5** | ~2.8× |
| ECDSA P-256 | verify | **6643.5** | 2068.1 | ~3.2× |
| SM2 | sign | 777.4 | **4479.1** | 超 OpenSSL |
| SM2 | verify | 929.5 | **2480.6** | 超 OpenSSL |
| Ed25519 | sign | **9551.7** | 7521.7 | ~1.3× |
| Ed25519 | verify | 3514.1 | **3765.8** | 超 OpenSSL |
| ECDH P-256 | agree | **4177.0** | 1463.9 | ~2.9× |
| X25519 | agree | **6323.9** | 4424.8 | ~1.4× |
| SM2 KAP | exchange | — | **454.9** | 仅 cryptolib |

---

## 解读要点

1. **短采样不可信**：先看输出里的秒数与 `(iters=N)`。
2. **本趟热机**：双方绝对值偏低；只信同次成对倍数。
3. **CTR / GCM**：本趟 AES-128-GCM 约 **1.5×** OpenSSL。
4. **SM3 / SM4**：加速路径高于本机 OpenSSL。
5. **非对称**：阶域紧凑逆元后 ECDSA sign ~**2.8×**；ECDH/verify ~2.9–3.2×；**SM2 签验大幅超过本机 OpenSSL**；Ed25519/X25519 约 **1.3–1.4×**。RSA sign 仍约 **4×**。
6. **流程**：每次成对基准跑完后，用两份 `build/bench_*_out.txt` **整表重填本文**。
