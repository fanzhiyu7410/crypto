# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-11 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw` |
| 口径 | **bulk=64 MiB，min_sec=3.0**（同次成对） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 / VPCLMUL |
| OS | Windows 10（win32 10.0.26300） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `bench_openssl.exe` | `bench_hw.exe` |
| 参数 | `67108864 3`（块字节，最短秒；默认同此） | 同左 |
| 对称计时 | init/密钥一次 → 连续 `EncryptUpdate` 至 ≥min_sec | 同：连续 `crypto_cipher_update` |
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
```

本机 `openssl speed -evp aes-128-gcm -elapsed -seconds 3` 在 **16 KiB** 块约 **12 GB/s**；本表用 **64 MiB** 连续流，更偏大块/缓存压力，绝对值会低于 speed 小块峰值，但双端同口径可比。

---

## 抖动说明（必读）

即便已改为 ≥3s 墙钟，**绝对值仍会大幅波动**（睿频 / 温度 / 前序用例把机器烤热）。同机连跑三轮完整套件时，OpenSSL AES-128-GCM 曾出现约 **2950 / 5420 / 4090** MiB/s；cryptolib 同项约 **3660 / 2740 / 3330**。

因此：

- 表中数字只代表**同次成对**快照，**不要跨次、跨文档比绝对值**。
- 比相对倍数时，只用同一次 `bench_pair` 输出；看 `(iters=N)` 与秒数是否 ≥ `min_sec`。
- 旧口径「固定 rounds、总时长 0.1–0.2s」更不可信，已废弃。

---

## 摘要 / MAC（MiB/s，64 MiB 块，≥3s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 1253.8 | 215.1 | SHA-NI **1594.5** |
| SHA-512 | 607.6 | **440.8** | BMI2 358.0 |
| SM3 | 141.4 | 159.9 | BMI2 **215.7** |
| HMAC-SHA256 | 1511.1 | 241.8 | SHA-NI **1285.5** |

---

## 对称（MiB/s，64 MiB 块，≥3s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | --- |
| AES-128-ECB | **6240.8** | 295.1 | AES-NI **5303.2** | ~1.18× |
| AES-128-CBC | **1827.4** | 279.1 | AES-NI **1604.8** | ~1.14× |
| AES-128-CTR | **4714.3** | 209.2 | VAES **3837.1** | ~1.23× |
| AES-128-GCM | **5597.7** | 155.7 | VAES+VPCLMUL **3315.5** | ~1.69× |
| AES-256-GCM | **5637.2** | 127.9 | VAES+VPCLMUL **3367.8** | ~1.67× |
| SM4-CBC | 106.5 | 86.1 | x64 T 汇编 **147.6** | 超 OpenSSL |
| SM4-CTR | 102.3 | 92.9 | x64 T 汇编 **278.0** | 超 OpenSSL |
| SM4-GCM | — | 74.7 | x64 T 汇编 **280.3** | — |

---

## 解读要点

1. **短采样不可信**：AES-HW 总时间 <1s 时，数字可差数倍；先看输出里的秒数与 `(iters=N)`。
2. **≥3s 仍有抖动**：功率墙/温度会让同机连跑差到接近 2×；只信同次成对倍数。
3. **CTR / GCM**：优先 VAES-16；GCM = VAES 轮 ∥ 上一窗 **VPCLMUL** 四路 GHASH（同 EVEX 域）。本趟相对 OpenSSL 约 **1.7×**。
4. **SM3** BMI2 汇编（rorx + 扩展/压缩交错）高于 OpenSSL；软路径去掉 w1 预表。
5. **SM4** T 表汇编（逻辑旋转减栈写 + 1 路寄存器）在 CTR/GCM 上明显超过本机 OpenSSL（无 SM4-GCM 对照）。
