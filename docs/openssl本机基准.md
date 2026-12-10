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
| cryptolib 加速要点 | AES VAES+VPCLMUL；SM3/SM4 asm；RSA（**1024 半模 MULX+ADX ASM**、uint64 模幂、7-bit 窗、mod_u64、CRT）；Fe256（ADX、6 齿 comb、表批仿射、ECDH 只出 x）；fe51 |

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
| SHA-256 | 3.082s | **726.9** | 35 |
| SHA-512 | 3.155s | **324.6** | 16 |
| SM3 | 3.189s | **80.3** | 4 |
| HMAC-SHA256 | 3.062s | **710.7** | 34 |
| AES-128-ECB | 3.011s | **2146.6** | 101 |
| AES-128-CBC | 3.009s | **1021.0** | 48 |
| AES-128-CTR | 3.024s | **2201.1** | 104 |
| AES-128-GCM | 3.000s | **2389.0** | 112 |
| AES-256-GCM | 3.012s | **2380.1** | 112 |
| SM4-CBC | 3.947s | **64.9** | 4 |
| SM4-CTR | 3.043s | **63.1** | 3 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 53.2 | sign **2030.1** | **24630.5** |
| ECDSA P-256 | 2218.3 | sign **13413.5** | **6824.2** |
| SM2 sign | 1002.5 | sign **919.8** | **958.1** |
| Ed25519 | 4734.8 | sign **9247.4** | **3910.3** |
| ECDH P-256 | — | agree **3725.2** | — |
| X25519 | — | agree **6107.9** | — |
| SM2 KAP | — | unavailable | — |

---

## cryptolib 原始结果（`bench_hw`，同次）

### 摘要 / 对称

| 项目 | 路径 | 墙钟 | MiB/s | iters |
| --- | --- | ---: | ---: | ---: |
| SHA-256 | SHA-NI | 3.028s | **697.5** | 33 |
| SHA-512 | software | 3.010s | **170.1** | 8 |
| SM3 | BMI2 | 3.088s | **103.6** | 5 |
| HMAC-SHA256 | SHA-NI | 3.006s | **702.5** | 33 |
| AES-128-ECB | AES-NI | 3.003s | **1982.0** | 93 |
| AES-128-CBC | AES-NI | 3.005s | **915.7** | 43 |
| AES-128-CTR | VAES | 3.009s | **1871.5** | 88 |
| AES-128-GCM | VAES+VPCLMUL | 3.015s | **1677.0** | 79 |
| AES-256-GCM | VAES+VPCLMUL | 3.020s | **1589.3** | 75 |
| SM4-CBC | x64 T | 3.212s | **79.7** | 4 |
| SM4-CTR | x64 T | 3.294s | **116.6** | 6 |
| SM4-GCM | x64 T | 3.221s | **119.2** | 6 |

### 非对称（ops/s）

| 项目 | keygen | sign / agree | verify |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 3.2 | sign **471.2** | **9218.3** |
| ECDSA P-256 | 473.8 | sign **9332.4** | **2911.9** |
| SM2 sign | 14641.3 | sign **6486.0** | **2615.0** |
| Ed25519 | 4027.4 | sign **7563.0** | **3776.5** |
| ECDH P-256 | — | agree **1622.9** | — |
| X25519 | — | agree **4976.6** | — |
| SM2 KAP | — | exchange **452.1** | — |

---

## 摘要 / MAC 对照（MiB/s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | **726.9** | 122.7 | SHA-NI 697.5 |
| SHA-512 | **324.6** | **170.1** | BMI2 169.9 |
| SM3 | 80.3 | 86.7 | BMI2 **103.6** |
| HMAC-SHA256 | **710.7** | 115.1 | SHA-NI 702.5 |

---

## 对称对照（MiB/s）

| 项目 | OpenSSL | cryptolib 加速 | 约差 |
| --- | ---: | ---: | --- |
| AES-128-ECB | **2146.6** | 1982.0 | ~1.08× |
| AES-128-CBC | **1021.0** | 915.7 | ~1.11× |
| AES-128-CTR | **2201.1** | 1871.5 | ~1.18× |
| AES-128-GCM | **2389.0** | 1677.0 | ~1.42× |
| AES-256-GCM | **2380.1** | 1589.3 | ~1.50× |
| SM4-CBC | 64.9 | **79.7** | 超 OpenSSL |
| SM4-CTR | 63.1 | **116.6** | 超 OpenSSL |

---

## 非对称对照（ops/s）

| 项目 | 指标 | OpenSSL | cryptolib | 约差 |
| --- | --- | ---: | ---: | --- |
| RSA-2048 | sign | **2030.1** | 471.2 | ~4.3× |
| RSA-2048 | verify | **24630.5** | 9218.3 | ~2.7× |
| ECDSA P-256 | sign | **13413.5** | 9332.4 | ~1.4× |
| ECDSA P-256 | verify | **6824.2** | 2911.9 | ~2.3× |
| SM2 | sign | 919.8 | **6486.0** | 超 OpenSSL |
| SM2 | verify | 958.1 | **2615.0** | 超 OpenSSL |
| Ed25519 | sign | **9247.4** | 7563.0 | ~1.2× |
| Ed25519 | verify | **3910.3** | 3776.5 | ~1.04× |
| ECDH P-256 | agree | **3725.2** | 1622.9 | ~2.3× |
| X25519 | agree | **6107.9** | 4976.6 | ~1.2× |
| SM2 KAP | exchange | — | **452.1** | 仅 cryptolib |

---

## 解读要点

1. **只信同次倍数**；本趟 OpenSSL RSA/ECC 绝对速度偏高，倍数会放大。
2. **RSA 半模 1024 MULX+ADX 已接线并通过 4096 差分与 84 单测**。绝对 sign 约 **471 ops/s**（未接线 C CIOS 同机约 286；MULX+ADC 中间态约 348）。相对本趟 OpenSSL 仍约 **4.3×**。
3. 根因备忘：条件减循环里 `incl`+`cmpl` 会毁掉 `sbb` 借位 → 已改为 `dec`/`jnz`；ADX 内层必须全展开（循环里的 `inc`/`cmp` 破坏 OF）。
4. 下一步：2048 全模 ASM、ECC verify/ECDH 再压。
5. 每次成对跑完后用两份 `build/bench_*_out.txt` **整表重填本文**。
