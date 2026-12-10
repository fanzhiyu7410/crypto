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
| cryptolib 加速要点 | AES VAES+VPCLMUL；SM3/SM4 asm；RSA CRT（twok 约化 + qinv Mont）；**P-256/SM2 Fe256**（ADX、4 齿 comb、**可变基奇数窗**、阶逆元）；Ed25519/X25519 **fe51** |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3`（块字节，最短秒；默认同此） | 同左 |
| 对称计时 | init/密钥一次 → 连续 `EncryptUpdate` 至 ≥min_sec | 同：连续 `crypto_cipher_update` |
| 非对称 | EVP | Fe256 comb/奇数窗 / RSA CRT / fe51 |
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

即便已改为 ≥3s 墙钟，**绝对值仍会大幅波动**（睿频 / 温度 / 前序用例把机器烤热）。**只信同次倍数**。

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
| SHA-256 | 3.037s | **1580.8** | 75 |
| SHA-512 | 3.107s | **494.4** | 24 |
| SM3 | 3.199s | **80.0** | 4 |
| HMAC-SHA256 | 3.043s | **672.9** | 32 |
| AES-128-ECB | 3.000s | **2303.7** | 108 |
| AES-128-CBC | 3.022s | **1016.4** | 48 |
| AES-128-CTR | 3.018s | **2184.3** | 103 |
| AES-128-GCM | 3.010s | **2530.5** | 119 |
| AES-256-GCM | 3.007s | **2404.7** | 113 |
| SM4-CBC | 3.073s | **62.5** | 3 |
| SM4-CTR | 3.102s | **61.9** | 3 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 12.7 | sign **1301.6** | **23391.8** |
| ECDSA P-256 | 2106.1 | sign **15552.1** | **5564.1** |
| SM2 sign | 938.2 | sign **957.2** | **900.4** |
| Ed25519 | 3753.8 | sign **10386.2** | **4675.7** |
| ECDH P-256 | — | agree **4164.0** | — |
| X25519 | — | agree **6551.5** | — |
| SM2 KAP (A+B) | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

来源：`build/bench_out.txt`。下列为加速路径（无加速则取 software）。

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.014s | **743.2** | 35 |
| SHA-512 | BMI2 | 3.121s | **184.6** | 9 |
| SM3 | BMI2 | 3.321s | **115.6** | 6 |
| HMAC-SHA256 | SHA-NI | 3.041s | **715.6** | 34 |
| AES-128-ECB | AES-NI | 3.016s | **2037.4** | 96 |
| AES-128-CBC | AES-NI | 3.062s | **961.3** | 46 |
| AES-128-CTR | VAES | 3.009s | **1892.8** | 89 |
| AES-128-GCM | VAES+VPCLMUL | 3.009s | **1701.4** | 80 |
| AES-256-GCM | VAES+VPCLMUL | 3.031s | **1647.0** | 78 |
| SM4-CBC | x64 T | 3.090s | **82.9** | 4 |
| SM4-CTR | x64 T | 3.349s | **133.8** | 7 |
| SM4-GCM | x64 T | 3.277s | **117.2** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 4.6 | sign **308.7** | **11750.9** |
| ECDSA P-256 | 561.1 | sign **6590.6** | **2282.4** |
| SM2 sign | 7898.9 | sign **4806.7** | **2395.8** |
| Ed25519 | 5995.2 | sign **6929.3** | **4356.0** |
| ECDH P-256 | — | agree **1919.2** | — |
| X25519 | — | agree **5105.0** | — |
| SM2 KAP (A+B) | — | exchange **468.6** | — |

---

## 摘要 / MAC 对照（MiB/s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | **1580.8** | 118.5 | SHA-NI 743.2 |
| SHA-512 | **494.4** | 181.5 | BMI2 184.6 |
| SM3 | 80.0 | 98.3 | BMI2 **115.6** |
| HMAC-SHA256 | 672.9 | 123.3 | SHA-NI **715.6** |

---

## 对称对照（MiB/s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | --- |
| AES-128-ECB | **2303.7** | 162.5 | AES-NI 2037.4 | ~1.13× |
| AES-128-CBC | **1016.4** | 131.9 | AES-NI 961.3 | ~1.06× |
| AES-128-CTR | **2184.3** | 129.7 | VAES 1892.8 | ~1.15× |
| AES-128-GCM | **2530.5** | 84.7 | VAES+VPCLMUL 1701.4 | ~1.49× |
| AES-256-GCM | **2404.7** | 68.6 | VAES+VPCLMUL 1647.0 | ~1.46× |
| SM4-CBC | 62.5 | 51.3 | x64 T **82.9** | 超 OpenSSL |
| SM4-CTR | 61.9 | 53.9 | x64 T **133.8** | 超 OpenSSL |
| SM4-GCM | — | 42.3 | x64 T **117.2** | — |

---

## 非对称对照（ops/s，同次成对）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **1301.6** | 308.7 | ~4.2× |
| RSA-2048 | verify | **23391.8** | 11750.9 | ~2.0× |
| ECDSA P-256 | sign | **15552.1** | **6590.6** | ~2.4× |
| ECDSA P-256 | verify | **5564.1** | **2282.4** | ~2.4× |
| SM2 | sign | 957.2 | **4806.7** | 超 OpenSSL |
| SM2 | verify | 900.4 | **2395.8** | 超 OpenSSL |
| Ed25519 | sign | **10386.2** | 6929.3 | ~1.5× |
| Ed25519 | verify | **4675.7** | 4356.0 | ~1.1× |
| ECDH P-256 | agree | **4164.0** | **1919.2** | ~2.2× |
| X25519 | agree | **6551.5** | 5105.0 | ~1.3× |
| SM2 KAP | exchange | — | **468.6** | 仅 cryptolib |

---

## 解读要点

1. **短采样不可信**：先看秒数与 `(iters=N)`。
2. **只信同次成对倍数**；本趟 OpenSSL SHA-256 偏冷机峰值。
3. **GCM** 约 **1.5×** OpenSSL。
4. **非对称**：奇数窗后 ECDH/ECDSA ~**2.2–2.4×**；**SM2 签验大幅超过本机 OpenSSL**；RSA sign 仍约 **4×**（半模 Mont 乘为主瓶颈）。
5. **流程**：每次成对基准跑完后，用两份 `build/bench_*_out.txt` **整表重填本文**。
