# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小 × 固定次数**，密钥只设一次，计时圈内只跑加密/摘要更新。  
**勿与不同机器、或未加 `-elapsed` 的 `openssl speed`（用 CPU time 作除数会虚高）混比。**

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-11 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw` |
| 口径 | **bulk=8 MiB，rounds=32**（摘要与对称同一 `rounds`） |
| OS | Windows 10（win32 10.0.26300） |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | 默认 `8388608 32` | 同左 |
| 对称计时 | init/密钥一次 → 循环 `EncryptUpdate` | init/密钥一次 → 循环 `crypto_cipher_update` |
| 填充 | ECB/CTR/GCM 关 PKCS；CBC 用 PKCS7 | 与上对齐 |

校验：同机 `openssl speed -elapsed -seconds 3 -bytes 8388608 -evp aes-128-ecb` 应与 `bench_openssl` 同量级（允许 ~20%  harness 差）。

```powershell
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
$env:OPENSSL_ROOT_DIR = "$env:CONDA_PREFIX\Library"   # 若需要
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target bench_hw bench_openssl
.\tools\bench_pair.ps1 8388608 32
```

---

## 摘要 / MAC（MiB/s，8 MiB × 32）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | **671.6** | 121.4 | SHA-NI **774.6**（本趟见 bench_out；成对以同次为准） |
| SHA-512 | **323.2** | 178.1 | BMI2 ~182 |
| SM3 | **78.4** | 102.0 | BMI2 ~102 |
| HMAC-SHA256 | **731.5** | 126.8 | SHA-NI ~813 |

> 上表 OpenSSL 列为同次 `bench_openssl`；cryptolib 加速列若跨趟请以 `build/bench_out.txt` 为准。

---

## 对称（MiB/s，8 MiB × 32，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | ---: |
| AES-128-ECB | **2054.9** | 158.7 | AES-NI **1961.5** | ~1.05× |
| AES-128-CBC | **1133.4** | 138.2 | AES-NI **988.8** | ~1.15× |
| AES-128-CTR | **1928.3** | 130.5 | AES-NI **1527.2** | ~1.26× |
| AES-128-GCM | **2526.0** | 82.7 | AES-NI+PCLMUL **1173.9** | ~2.15× |
| AES-256-GCM | **2203.7** | 65.4 | AES-NI+PCLMUL **1077.4** | ~2.04× |
| SM4-CBC | **66.6** | 51.6 | T-table **71.2** | ≈持平/略超 |
| SM4-CTR | **66.5** | 51.4 | T-table **93.4** | 超 OpenSSL |
| SM4-GCM | — | 42.2 | T-table **97.1** | — |

参考：同机 `openssl speed -elapsed` AES-128-ECB ≈ **2537 MiB/s**、GCM ≈ **3224 MiB/s**（按时长、内部循环；与 `bench_openssl` 同量级）。

---

## 解读要点

1. **以前不准确**：`speed` 默认用 CPU time、且与「每轮 oneshot 重设密钥」混比，OpenSSL 会被抬到数 GB～十余 GB 的虚高。
2. 现口径下 AES-ECB/CBC 已接近；CTR 约 1.3×；GCM 仍约 **2×**。
3. 只比较同次 `bench_openssl` + `bench_hw` 输出。
