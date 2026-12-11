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
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL / BMI2 / ADX / IFMA |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| cryptolib 加速要点 | AES VAES+VPCLMUL（GCM H^32 + 512B）；SHA-512 BMI2+AVX512；RSA IFMA；Ed25519 32×8 comb；P-256 8-bit 有符号固定基；X25519 fe64 寄存器调度 + 运行位 cswap |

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
| SHA-256 | 3.011s | **1636.6** | 77 |
| SHA-512 | 3.072s | **749.9** | 36 |
| SM3 | 3.334s | **192.0** | 10 |
| HMAC-SHA256 | 3.018s | **1611.9** | 76 |
| AES-128-ECB | 3.003s | **7182.3** | 337 |
| AES-128-CBC | 3.026s | **1924.6** | 91 |
| AES-128-CTR | 3.008s | **7638.7** | 359 |
| AES-128-GCM | 3.000s | **8554.5** | 401 |
| AES-256-GCM | 3.002s | **8741.2** | 410 |
| SM4-CBC | 3.284s | **116.9** | 6 |
| SM4-CTR | 3.141s | **122.2** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 41.3 | sign **3971.5** | **55784.1** |
| ECDSA P-256 | 6626.9 | sign **43369.6** | **16641.2** |
| SM2 sign | 2402.7 | sign **2874.7** | **3250.4** |
| Ed25519 | 11668.6 | sign **30397.2** | **10699.4** |
| ECDH P-256 | — | agree **9967.9** | — |
| X25519 | — | agree **17100.8** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.021s | **1673.6** | 79 |
| SHA-512 | BMI2 | 3.087s | **663.5** | 32 |
| SM3 | BMI2 | 3.003s | **277.1** | 13 |
| HMAC-SHA256 | SHA-NI | 3.033s | **1688.0** | 80 |
| AES-128-ECB | AES-NI | 3.007s | **7747.2** | 364 |
| AES-128-CBC | AES-NI | 3.014s | **1889.6** | 89 |
| AES-128-CTR | VAES | 3.006s | **5387.2** | 253 |
| AES-128-GCM | VAES+VPCLMUL | 3.004s | **5475.5** | 257 |
| AES-256-GCM | VAES+VPCLMUL | 3.001s | **5161.2** | 242 |
| SM4-CBC | x64 T | 3.391s | **151.0** | 8 |
| SM4-CTR | x64 T | 3.173s | **322.8** | 16 |
| SM4-GCM | x64 T | 3.054s | **314.3** | 15 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 12.3 | sign **3847.0** | **59172.9** |
| ECDSA P-256 | 384.5 | sign **43041.2** | **30579.8** |
| SM2 sign | 353.3 | sign **21530.0** | **30941.5** |
| Ed25519 | 5543.2 | sign **46990.9** | **13404.1** |
| ECDH P-256 | — | agree **26575.8** | — |
| X25519 | — | agree **15870.8** | — |
| SM2 KAP | — | exchange **1395.0** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 1636.6 | 298.3 | SHA-NI **1673.6** |
| SHA-512 | **749.9** | 465.0 | BMI2 663.5 |
| SM3 | 192.0 | 186.3 | BMI2 **277.1** |
| HMAC-SHA256 | 1611.9 | 302.0 | SHA-NI **1688.0** |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | 7182.3 | **7747.2** | 超 OpenSSL |
| AES-128-CBC | **1924.6** | 1889.6 | ~1.02× |
| AES-128-CTR | **7638.7** | 5387.2 | ~1.42× |
| AES-128-GCM | **8554.5** | 5475.5 | ~1.56× |
| AES-256-GCM | **8741.2** | 5161.2 | ~1.69× |
| SM4-CBC | 116.9 | **151.0** | 超 OpenSSL |
| SM4-CTR | 122.2 | **322.8** | 超 OpenSSL |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **3971.5** | 3847.0 | ~1.03× |
| RSA-2048 | verify | 55784.1 | **59172.9** | 超 OpenSSL |
| ECDSA P-256 | sign | **43369.6** | 43041.2 | ~1.01× |
| ECDSA P-256 | verify | 16641.2 | **30579.8** | 超 OpenSSL |
| SM2 | sign | 2874.7 | **21530.0** | 超 OpenSSL |
| SM2 | verify | 3250.4 | **30941.5** | 超 OpenSSL |
| Ed25519 | sign | 30397.2 | **46990.9** | 超 OpenSSL ~1.55× |
| Ed25519 | verify | 10699.4 | **13404.1** | 超 OpenSSL ~1.25× |
| ECDH P-256 | agree | 9967.9 | **26575.8** | 超 OpenSSL |
| X25519 | agree | **17100.8** | 15870.8 | ~1.08× |
| SM2 KAP | exchange | — | **1395.0** | 仅 cryptolib |

---

## 解读要点

1. **ECDSA P-256 sign**：8-bit 有符号固定基（~32 混合加、0 倍点）后同次约 **1.01×**，基本追平。
2. **X25519**：fe64 乘法寄存器调度 + 运行位 cswap + 条件 ±38 后约 **1.08×**（此前约 1.12–1.37×）。
3. **SHA-512** 约 1.13×；Ed25519 / SM2 / ECDH / RSA verify 仍超 OpenSSL。
4. **仍明显落后**：AES-GCM、AES-128-CTR（本趟绝对值偏高/偏低都看倍数）。
5. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。
