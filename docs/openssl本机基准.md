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
| cryptolib 加速要点 | AES VAES+VPCLMUL（GCM H^32 + 512B fuse）；SHA-512 BMI2+AVX512 调度；SM3/SM4 asm；RSA IFMA；Ed25519 32×8 comb；X25519 fe64 加法链求逆 + 阶梯汇编 |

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
| SHA-256 | 3.009s | **1489.0** | 70 |
| SHA-512 | 3.032s | **696.5** | 33 |
| SM3 | 3.331s | **172.9** | 9 |
| HMAC-SHA256 | 3.036s | **1538.7** | 73 |
| AES-128-ECB | 3.008s | **5233.7** | 246 |
| AES-128-CBC | 3.028s | **1838.6** | 87 |
| AES-128-CTR | 3.012s | **4994.1** | 235 |
| AES-128-GCM | 3.006s | **5513.9** | 259 |
| AES-256-GCM | 3.001s | **5503.0** | 258 |
| SM4-CBC | 3.401s | **112.9** | 6 |
| SM4-CTR | 3.300s | **116.4** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 18.9 | sign **3167.6** | **48838.4** |
| ECDSA P-256 | 4478.3 | sign **35039.9** | **13787.3** |
| SM2 sign | 1740.0 | sign **2448.2** | **2606.8** |
| Ed25519 | 6502.0 | sign **24721.1** | **9164.6** |
| ECDH P-256 | — | agree **8750.2** | — |
| X25519 | — | agree **15536.8** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.024s | **1502.5** | 71 |
| SHA-512 | BMI2 | 3.073s | **604.0** | 29 |
| SM3 | BMI2 | 3.013s | **254.9** | 12 |
| HMAC-SHA256 | SHA-NI | 3.016s | **1548.9** | 73 |
| AES-128-ECB | AES-NI | 3.010s | **4868.8** | 229 |
| AES-128-CBC | AES-NI | 3.014s | **1762.3** | 83 |
| AES-128-CTR | VAES | 3.001s | **3689.0** | 173 |
| AES-128-GCM | VAES+VPCLMUL | 3.003s | **4113.6** | 193 |
| AES-256-GCM | VAES+VPCLMUL | 3.004s | **3579.8** | 168 |
| SM4-CBC | x64 T | 3.034s | **147.6** | 7 |
| SM4-CTR | x64 T | 3.221s | **278.1** | 14 |
| SM4-GCM | x64 T | 3.102s | **288.9** | 14 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 42.6 | sign **3340.1** | **54772.6** |
| ECDSA P-256 | 296.7 | sign **31815.1** | **25821.7** |
| SM2 sign | 343.6 | sign **19931.5** | **27939.0** |
| Ed25519 | 6485.1 | sign **42386.5** | **12110.8** |
| ECDH P-256 | — | agree **23231.1** | — |
| X25519 | — | agree **13869.4** | — |
| SM2 KAP | — | exchange **1290.8** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 1489.0 | 263.6 | SHA-NI **1502.5** |
| SHA-512 | **696.5** | 421.9 | BMI2 604.0 |
| SM3 | 172.9 | 178.4 | BMI2 **254.9** |
| HMAC-SHA256 | 1538.7 | 266.0 | SHA-NI **1548.9** |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | **5233.7** | 4868.8 | ~1.07× |
| AES-128-CBC | **1838.6** | 1762.3 | ~1.04× |
| AES-128-CTR | **4994.1** | 3689.0 | ~1.35× |
| AES-128-GCM | **5513.9** | 4113.6 | ~1.34× |
| AES-256-GCM | **5503.0** | 3579.8 | ~1.54× |
| SM4-CBC | 112.9 | **147.6** | 超 OpenSSL |
| SM4-CTR | 116.4 | **278.1** | 超 OpenSSL |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | 3167.6 | **3340.1** | 超 OpenSSL |
| RSA-2048 | verify | 48838.4 | **54772.6** | 超 OpenSSL |
| ECDSA P-256 | sign | **35039.9** | 31815.1 | ~1.10× |
| ECDSA P-256 | verify | 13787.3 | **25821.7** | 超 OpenSSL |
| SM2 | sign | 2448.2 | **19931.5** | 超 OpenSSL |
| SM2 | verify | 2606.8 | **27939.0** | 超 OpenSSL |
| Ed25519 | sign | 24721.1 | **42386.5** | 超 OpenSSL ~1.71× |
| Ed25519 | verify | 9164.6 | **12110.8** | 超 OpenSSL ~1.32× |
| ECDH P-256 | agree | 8750.2 | **23231.1** | 超 OpenSSL |
| X25519 | agree | **15536.8** | 13869.4 | ~1.12× |
| SM2 KAP | exchange | — | **1290.8** | 仅 cryptolib |

---

## 解读要点

1. **SHA-512**：Maj 复用 + 有 AVX512 时走向量消息调度；同次差距约 **1.15×**（此前约 1.37×）。
2. **X25519**：加法链求逆 + 阶梯汇编后约 **1.12×**（此前约 1.37×）。
3. **AES-GCM**：H^32 + 512B fuse 已接线；本趟 AES-128 ~1.34×、AES-256 ~1.54×（绝对值受睿频影响大，以倍数为准）。
4. **Ed25519 / SM2 / ECDH / RSA** 多数量级仍超或持平 OpenSSL。
5. **仍明显落后**：AES-256-GCM、AES-128-CTR、AES-128-GCM。
6. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。
