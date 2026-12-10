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
| cryptolib 加速要点 | AES VAES+VPCLMUL；SM3/SM4 asm；RSA Mont 缓存+e=65537+4×64 CIOS；**P-256/SM2 Fe256**（uint64×4 + ADX Mont，**4 齿 comb + 混合加点**，验签 3-bit 联合窗）；Ed25519/X25519 **fe51** |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3`（块字节，最短秒；默认同此） | 同左 |
| 对称计时 | init/密钥一次 → 连续 `EncryptUpdate` 至 ≥min_sec | 同：连续 `crypto_cipher_update` |
| 非对称 | EVP（RSA/ECDSA/SM2/Ed25519/ECDH/X25519） | Fe256 comb / mont 缓存 / MULX+ADX / fe51 |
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

即便已改为 ≥3s 墙钟，**绝对值仍会大幅波动**（睿频 / 温度 / 前序用例把机器烤热）。同机连跑时 OpenSSL AES-GCM、ECDSA sign 等可差数倍。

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
| SHA-256 | 3.029s | **781.7** | 37 |
| SHA-512 | 3.079s | **353.4** | 17 |
| SM3 | 3.087s | **82.9** | 4 |
| HMAC-SHA256 | 3.072s | **770.9** | 37 |
| AES-128-ECB | 3.015s | **2377.8** | 112 |
| AES-128-CBC | 3.049s | **1133.6** | 54 |
| AES-128-CTR | 3.006s | **2512.0** | 118 |
| AES-128-GCM | 3.012s | **3016.9** | 142 |
| AES-256-GCM | 3.001s | **3135.3** | 147 |
| SM4-CBC | 3.681s | **69.5** | 4 |
| SM4-CTR | 3.722s | **68.8** | 4 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 9.1 | sign **2271.5** | **18293.2** |
| ECDSA P-256 | 2868.6 | sign **13371.7** | **6210.1** |
| SM2 sign | 1013.0 | sign **993.8** | **1063.9** |
| Ed25519 | 4539.3 | sign **10355.2** | **4384.6** |
| ECDH P-256 | — | agree **4264.0** | — |
| X25519 | — | agree **6223.2** | — |
| SM2 KAP (A+B) | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

来源：`build/bench_out.txt`。下列为加速路径（无加速则取 software）。

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.015s | **785.3** | 37 |
| SHA-512 | software | 3.000s | **192.0** | 9 |
| SM3 | BMI2 | 3.327s | **115.4** | 6 |
| HMAC-SHA256 | SHA-NI | 3.048s | **776.9** | 37 |
| AES-128-ECB | AES-NI | 3.012s | **2380.2** | 112 |
| AES-128-CBC | AES-NI | 3.042s | **1009.7** | 48 |
| AES-128-CTR | VAES | 3.014s | **2080.8** | 98 |
| AES-128-GCM | VAES+VPCLMUL | 3.010s | **2041.3** | 96 |
| AES-256-GCM | VAES+VPCLMUL | 3.032s | **1836.3** | 87 |
| SM4-CBC | x64 T | 3.663s | **87.4** | 5 |
| SM4-CTR | x64 T | 3.013s | **127.5** | 6 |
| SM4-GCM | x64 T | 3.048s | **126.0** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 1.5 | sign **278.3** | **12335.8** |
| ECDSA P-256 | 288.1 | sign **5141.7** | **1965.6** |
| SM2 sign | 8389.3 | sign **3998.2** | **2895.5** |
| Ed25519 | 4852.0 | sign **7212.7** | **4362.5** |
| ECDH P-256 | — | agree **1838.7** | — |
| X25519 | — | agree **5601.5** | — |
| SM2 KAP (A+B) | — | exchange **489.4** | — |

---

## 摘要 / MAC 对照（MiB/s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 781.7 | 124.4 | SHA-NI **785.3** |
| SHA-512 | **353.4** | **192.0** | BMI2 185.0 |
| SM3 | 82.9 | 96.8 | BMI2 **115.4** |
| HMAC-SHA256 | 770.9 | 126.2 | SHA-NI **776.9** |

---

## 对称对照（MiB/s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | --- |
| AES-128-ECB | 2377.8 | 161.6 | AES-NI **2380.2** | ≈持平 |
| AES-128-CBC | **1133.6** | 139.6 | AES-NI 1009.7 | ~1.12× |
| AES-128-CTR | **2512.0** | 129.6 | VAES 2080.8 | ~1.21× |
| AES-128-GCM | **3016.9** | 85.6 | VAES+VPCLMUL 2041.3 | ~1.48× |
| AES-256-GCM | **3135.3** | 74.8 | VAES+VPCLMUL 1836.3 | ~1.71× |
| SM4-CBC | 69.5 | 55.8 | x64 T **87.4** | 超 OpenSSL |
| SM4-CTR | 68.8 | 53.7 | x64 T **127.5** | 超 OpenSSL |
| SM4-GCM | — | 43.3 | x64 T **126.0** | — |

---

## 非对称对照（ops/s，同次成对）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **2271.5** | 278.3 | ~8.2× |
| RSA-2048 | verify | **18293.2** | **12335.8** | ~1.5× |
| ECDSA P-256 | sign | **13371.7** | **5141.7** | ~2.6× |
| ECDSA P-256 | verify | **6210.1** | 1965.6 | ~3.2× |
| SM2 | sign | 993.8 | **3998.2** | 超 OpenSSL |
| SM2 | verify | 1063.9 | **2895.5** | 超 OpenSSL |
| Ed25519 | sign | **10355.2** | 7212.7 | ~1.4× |
| Ed25519 | verify | **4384.6** | **4362.5** | ≈持平 |
| ECDH P-256 | agree | **4264.0** | 1838.7 | ~2.3× |
| X25519 | agree | **6223.2** | 5601.5 | ~1.1× |
| SM2 KAP | exchange | — | **489.4** | 仅 cryptolib |

相对 Fe256 初版：ECDSA sign ~2837→**5142**（+comb）；相对更早 Bn 路径 (~1110) 约 **4.6×**。

---

## 解读要点

1. **短采样不可信**：AES-HW 总时间 <1s 时，数字可差数倍；先看输出里的秒数与 `(iters=N)`。
2. **≥3s 仍有抖动**：只信同次成对倍数。
3. **CTR / GCM**：本趟 AES-128-GCM 约 **1.5×** OpenSSL。
4. **SM3 / SM4**：加速路径高于本机 OpenSSL。
5. **非对称**：Fe256+comb 后 ECDSA sign ~**2.6×** OpenSSL；ECDH/verify ~2.3–3.2×；**SM2 签验大幅超过本机 OpenSSL**；Ed25519/X25519 约 **1.1–1.4×**。RSA sign 仍偏慢。
6. **流程**：每次 `bench_pair` / 成对基准跑完后，用两份 `build/bench_*_out.txt` **整表重填本文**。
