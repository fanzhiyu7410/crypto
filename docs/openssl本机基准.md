# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要/签名，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。  
非对称：双方均按 `min_sec` 墙钟循环。SM2 KAP 仅 cryptolib。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-11 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw` |
| 口径 | **bulk=64 MiB，min_sec=3.0**（同次成对；非对称同 min_sec） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX / IFMA / GFNI |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES+VPCLMUL；SHA-512 BMI2+AVX512；SM3 BMI2 双块+ANDN；SM4 AVX512-GFNI / AVX2 S 盒；RSA IFMA；P-256/SM2 8-bit 有符号固定基；Ed25519 comb；X25519 fe64 |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3` | 同左 |

```powershell
# 务必空载
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
.\tools\bench_pair.ps1
```

---

## 抖动说明（必读）

1. **只信同次成对倍数**；绝对值随睿频/温度波动。
2. **必须空载**：IFMA 对 CPU 争用敏感，短 burst 也会偏向 OpenSSL。
3. 非对称与摘要/对称一样按 `min_sec` 墙钟计时。

---

## OpenSSL 原始结果（`bench_openssl`，64 MiB，≥3s）

### 摘要 / 对称

| 项目 | 墙钟 | MiB/s | iters |
| --- | ---: | ---: | ---: |
| SHA-256 | 3.015s | **1591.8** | 75 |
| SHA-512 | 3.024s | **740.7** | 35 |
| SM3 | 3.069s | **187.7** | 9 |
| HMAC-SHA256 | 3.012s | **1615.1** | 76 |
| AES-128-ECB | 3.002s | **7163.1** | 336 |
| AES-128-CBC | 3.017s | **1909.0** | 90 |
| AES-128-CTR | 3.001s | **7420.5** | 348 |
| AES-128-GCM | 3.002s | **8163.9** | 383 |
| AES-256-GCM | 3.003s | **8247.0** | 387 |
| SM4-CBC | 3.312s | **115.9** | 6 |
| SM4-CTR | 3.128s | **122.8** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 54.0 | sign **3945.8** | **55409.5** |
| ECDSA P-256 | 5040.3 | sign **43160.4** | **16290.2** |
| SM2 sign | 2863.7 | sign **2856.6** | **3197.8** |
| Ed25519 | 10940.9 | sign **30054.8** | **10646.8** |
| ECDH P-256 | — | agree **10040.8** | — |
| X25519 | — | agree **16795.0** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.032s | **1667.5** | 79 |
| SHA-512 | BMI2 | 3.009s | **659.3** | 31 |
| SM3 | BMI2 | 3.089s | **331.5** | 16 |
| HMAC-SHA256 | SHA-NI | 3.006s | **1682.2** | 79 |
| AES-128-ECB | AES-NI | 3.006s | **7324.0** | 344 |
| AES-128-CBC | AES-NI | 3.014s | **1868.5** | 88 |
| AES-128-CTR | VAES | 3.006s | **5365.8** | 252 |
| AES-128-GCM | VAES+VPCLMUL | 3.000s | **5333.0** | 250 |
| AES-256-GCM | VAES+VPCLMUL | 3.005s | **4877.6** | 229 |
| SM4-CBC | avx512-gfni | 3.072s | **145.9** | 7 |
| SM4-CTR | avx512-gfni | 3.060s | **815.7** | 39 |
| SM4-GCM | avx512-gfni | 3.062s | **857.0** | 41 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 29.7 | sign **3891.1** | **56267.1** |
| ECDSA P-256 | 386.3 | sign **43489.5** | **30282.9** |
| SM2 sign | 369.0 | sign **28410.5** | **33489.2** |
| Ed25519 | 8264.5 | sign **47757.2** | **13666.3** |
| ECDH P-256 | — | agree **25911.9** | — |
| X25519 | — | agree **16295.9** | — |
| SM2 KAP | — | exchange **1389.7** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 1591.8 | 297.1 | SHA-NI **1667.5** |
| SHA-512 | **740.7** | 461.7 | BMI2 659.3 |
| SM3 | 187.7 | 184.4 | BMI2 **331.5** |
| HMAC-SHA256 | 1615.1 | 297.4 | SHA-NI **1682.2** |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | 7163.1 | **7324.0** | 超 OpenSSL |
| AES-128-CBC | **1909.0** | 1868.5 | ~1.02× |
| AES-128-CTR | **7420.5** | 5365.8 | ~1.38× |
| AES-128-GCM | **8163.9** | 5333.0 | ~1.53× |
| AES-256-GCM | **8247.0** | 4877.6 | ~1.69× |
| SM4-CBC | 115.9 | **145.9** | 超 OpenSSL |
| SM4-CTR | 122.8 | **815.7** | 超 OpenSSL ~6.6× |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **3945.8** | 3891.1 | ~1.01× |
| RSA-2048 | verify | 55409.5 | **56267.1** | 超 OpenSSL |
| ECDSA P-256 | sign | 43160.4 | **43489.5** | 超 OpenSSL |
| ECDSA P-256 | verify | 16290.2 | **30282.9** | 超 OpenSSL |
| SM2 | sign | 2856.6 | **28410.5** | 超 OpenSSL ~9.9× |
| SM2 | verify | 3197.8 | **33489.2** | 超 OpenSSL ~10× |
| Ed25519 | sign | 30054.8 | **47757.2** | 超 OpenSSL ~1.59× |
| Ed25519 | verify | 10646.8 | **13666.3** | 超 OpenSSL ~1.28× |
| ECDH P-256 | agree | 10040.8 | **25911.9** | 超 OpenSSL |
| X25519 | agree | **16795.0** | 16295.9 | ~1.03× |
| SM2 KAP | exchange | — | **1389.7** | 仅 cryptolib |

---

## 解读要点

1. **SM4**：CTR/GCM 走 AVX512-GFNI 向量 S 盒后约 **816 / 857 MiB/s**，相对 OpenSSL 软件实现约 **6–7×**；CBC 仍偏单块 T 表。
2. **SM3**：BMI2 双块循环 + ANDN/寄存器换名后约 **332 MiB/s**，相对 OpenSSL 约 **1.77×**。
3. **SM2**：8-bit 有符号固定基 + 缓存 `(1+d)^{-1}` 后 sign/verify 约 **2.8万 / 3.3万 ops/s**，远超 OpenSSL。
4. **ECDSA P-256 sign / X25519** 同次已基本追平（约 1.00× / 1.03×）。
5. **仍明显落后**：AES-GCM、AES-128-CTR、SHA-512（约 1.12×）。
6. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。
