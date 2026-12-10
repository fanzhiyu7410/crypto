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
| cryptolib 加速要点 | AES VAES+VPCLMUL；SM3/SM4 asm；RSA（7-bit 窗、满宽 Mont、CRT twok）；**Fe256**（ADX、**5 齿 comb**、奇数窗、阶逆元）；fe51 |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3` | 同左 |
| 对称 | 连续 Update ≥min_sec | 同 |
| 非对称 | EVP | Fe256 / RSA Mont CRT / fe51 |

```powershell
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target bench_hw bench_openssl
.\build\examples\bench_openssl.exe 67108864 3 | Tee-Object build\bench_openssl_out.txt
.\build\examples\bench_hw.exe 67108864 3 | Tee-Object build\bench_out.txt
# 跑完后务必更新本文件
```

---

## 抖动说明（必读）

绝对值会随睿频/温度大幅波动；**只信同次成对倍数**。每次跑完基准都要重填本文件。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.062s | **773.4** | 37 |
| SHA-512 | 3.075s | **353.8** | 17 |
| SM3 | 3.061s | **83.6** | 4 |
| HMAC-SHA256 | 3.074s | **791.2** | 38 |
| AES-128-ECB | 3.019s | **2353.0** | 111 |
| AES-128-CBC | 3.016s | **1124.8** | 53 |
| AES-128-CTR | 3.004s | **2578.3** | 121 |
| AES-128-GCM | 3.014s | **2590.5** | 122 |
| AES-256-GCM | 3.007s | **2724.2** | 128 |
| SM4-CBC | 3.611s | **70.9** | 4 |
| SM4-CTR | 3.684s | **69.5** | 4 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 15.9 | sign **2265.3** | **22456.8** |
| ECDSA P-256 | 3057.2 | sign **14077.0** | **6047.1** |
| SM2 sign | 1201.5 | sign **1073.6** | **1075.3** |
| Ed25519 | 4420.9 | sign **13021.2** | **4204.4** |
| ECDH P-256 | — | agree **4190.9** | — |
| X25519 | — | agree **9333.1** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.003s | **809.9** | 38 |
| SHA-512 | software | 3.284s | **194.9** | 10 |
| SM3 | BMI2 | 3.284s | **116.9** | 6 |
| HMAC-SHA256 | SHA-NI | 3.026s | **782.6** | 37 |
| AES-128-ECB | AES-NI | 3.011s | **2359.2** | 111 |
| AES-128-CBC | AES-NI | 3.065s | **1023.2** | 49 |
| AES-128-CTR | VAES | 3.025s | **2136.9** | 101 |
| AES-128-GCM | VAES+VPCLMUL | 3.015s | **1995.6** | 94 |
| AES-256-GCM | VAES+VPCLMUL | 3.013s | **1826.5** | 86 |
| SM4-CBC | x64 T | 3.655s | **87.5** | 5 |
| SM4-CTR | x64 T | 3.282s | **136.5** | 7 |
| SM4-GCM | x64 T | 3.065s | **125.3** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 2.4 | sign **370.9** | **8920.2** |
| ECDSA P-256 | 596.6 | sign **9589.8** | **2536.3** |
| SM2 sign | 8695.7 | sign **5809.0** | **2460.3** |
| Ed25519 | 7158.2 | sign **7869.9** | **4262.3** |
| ECDH P-256 | — | agree **1490.6** | — |
| X25519 | — | agree **5272.6** | — |
| SM2 KAP | — | exchange **708.6** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 773.4 | 126.3 | SHA-NI **809.9** |
| SHA-512 | **353.8** | **194.9** | BMI2 188.9 |
| SM3 | 83.6 | 95.9 | BMI2 **116.9** |
| HMAC-SHA256 | **791.2** | 123.3 | SHA-NI 782.6 |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | 2353.0 | AES-NI **2359.2** | ≈持平 |
| AES-128-CBC | **1124.8** | 1023.2 | ~1.10× |
| AES-128-CTR | **2578.3** | 2136.9 | ~1.21× |
| AES-128-GCM | **2590.5** | 1995.6 | ~1.30× |
| AES-256-GCM | **2724.2** | 1826.5 | ~1.49× |
| SM4-CBC | 70.9 | **87.5** | 超 OpenSSL |
| SM4-CTR | 69.5 | **136.5** | 超 OpenSSL |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **2265.3** | 370.9 | ~6.1× |
| RSA-2048 | verify | **22456.8** | 8920.2 | ~2.5× |
| ECDSA P-256 | sign | **14077.0** | **9589.8** | ~1.5× |
| ECDSA P-256 | verify | **6047.1** | 2536.3 | ~2.4× |
| SM2 | sign | 1073.6 | **5809.0** | 超 OpenSSL |
| SM2 | verify | 1075.3 | **2460.3** | 超 OpenSSL |
| Ed25519 | sign | **13021.2** | 7869.9 | ~1.7× |
| Ed25519 | verify | 4204.4 | **4262.3** | ≈持平 |
| ECDH P-256 | agree | **4190.9** | 1490.6 | ~2.8× |
| X25519 | agree | **9333.1** | 5272.6 | ~1.8× |
| SM2 KAP | exchange | — | **708.6** | 仅 cryptolib |

---

## 解读要点

1. **只信同次倍数**；本趟 OpenSSL RSA sign 偏高（~2.2k）。
2. **ECDSA sign** 5 齿 comb 后约 **1.5×** OpenSSL（此前 ~2.4×+）。
3. **ECDH/verify** 仍约 **2.4–2.8×**（可变基域乘）。
4. **RSA sign** 仍主要吃 1024-bit 半模 Mont（相对 OpenSSL 汇编差一截）；绝对速度较前轮有提升。
5. **SM2** 签验继续大幅超过本机 OpenSSL。
6. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。
