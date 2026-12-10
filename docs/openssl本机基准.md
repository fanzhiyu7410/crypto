# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小**，计时圈内连续加密/摘要，直到墙钟 **≥ min_sec**（默认 3s）。  
对齐 `openssl speed -elapsed -seconds`；**勿**与未加 `-elapsed` 的 CPU-time 口径混比。

> **为何以前数字乱跳**：旧口径「64 MiB × 16 rounds」在 AES-HW 上往往只有 **0.1–0.2s**。  
> 睿频/调度噪声占比极大，同机连跑可出现 ~2500 与 ~7400 MiB/s 这种假差异。  
> 现改为最短 3s 墙钟后，AES 吞吐 normally 落在同一量级（约 ±10% 内，仍受温度影响）。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-11 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw` |
| 口径 | **bulk=64 MiB，min_sec=3.0**（同次成对） |
| CPU 特征 | AES-NI / SHA-NI / PCLMUL / VAES / AVX512 |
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

## 摘要 / MAC（MiB/s，64 MiB 块，≥3s）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 | 782.7 | 127.1 | SHA-NI **808.6** |
| SHA-512 | 333.8 | 205.7 | BMI2 204.7 |
| SM3 | 79.0 | 97.7 | BMI2 **157.5** |
| HMAC-SHA256 | 810.5 | 117.9 | SHA-NI **789.3** |

---

## 对称（MiB/s，64 MiB 块，≥3s，同次成对）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | --- |
| AES-128-ECB | **2411.5** | 152.7 | AES-NI **2219.5** | ≈持平 |
| AES-128-CBC | **1108.6** | 144.6 | AES-NI **990.1** | ~1.12× |
| AES-128-CTR | **2300.9** | 142.7 | VAES **2170.5** | ≈持平 |
| AES-128-GCM | **2508.7** | 86.0 | VAES+PCLMUL **1677.5** | ~1.50× |
| AES-256-GCM | **2686.4** | 91.9 | VAES+PCLMUL **1796.2** | ~1.50× |
| SM4-CBC | 62.2 | 56.1 | x64 T 汇编 **103.0** | 超 OpenSSL |
| SM4-CTR | 75.5 | 65.3 | x64 T 汇编 **172.2** | 超 OpenSSL |
| SM4-GCM | — | 45.7 | x64 T 汇编 **178.1** | — |

---

## 解读要点

1. **短采样不可信**：AES-HW 若总时间 <1s，数字可以「合法地」差数倍；看输出里的 `(iters=N)` 与秒数是否 ≥ min_sec。
2. **CTR / GCM** 优先 VAES-16；GCM = VAES CTR + VEX-PCLMUL GHASH（lag-1）。相对 OpenSSL 约 **1.5×**（同次成对）。
3. 温度仍会影响绝对值；比倍数必须同口径、同次成对，机器空闲时测更稳。
4. SM3 BMI2 汇编（rorx + 扩展/压缩交错）约 **2×** OpenSSL；软路径去掉 w1 预表。
5. SM4 T 表汇编：逻辑旋转减栈写 + 1 路寄存器展开；CTR/GCM 约 **170+** MiB/s，明显超过本机 OpenSSL（无 SM4-GCM 对照）。
