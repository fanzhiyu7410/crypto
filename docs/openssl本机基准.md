# OpenSSL 本机基准（对照用）

与 cryptolib **同一测量口径**：固定 **块大小 × 固定次数**，再换算 MiB/s。  
**勿与不同机器、不同 OpenSSL 构建、或「按时长」与「按次数」混比。**

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-10 |
| OpenSSL | 3.5.9（`bench_openssl`） |
| cryptolib | **Release**，`bench_hw` |
| 口径 | **bulk=8 MiB，rounds=32**（摘要与对称同一 `rounds`） |
| OS | Windows 10（win32 10.0.26300） |
| 并行 | 单进程 |

> **对照务必用 Release。**  
> 旧法 `openssl speed -seconds N` 按时长自适应次数，快算法计时短、热节流后漂移大；现两侧都按固定次数循环（含每次 encrypt 的完整 init，口径一致）。

## 对照方法

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 工具 | `.\build\examples\bench_openssl.exe` | `.\build\examples\bench_hw.exe` |
| 参数 | `[bulk_bytes] [rounds]`，默认 `8388608 32` | 同左 |
| 吞吐 | **MiB/s**（\(1024^2\)） | 同左 |

```powershell
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
# conda OpenSSL 示例：
# $env:OPENSSL_ROOT_DIR = "$env:CONDA_PREFIX\Library"

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target bench_hw bench_openssl

$b = 8388608; $n = 32
.\build\examples\bench_openssl.exe $b $n | Tee-Object build\bench_openssl_out.txt
.\build\examples\bench_hw.exe $b $n      | Tee-Object build\bench_out.txt
# 或：.\tools\bench_pair.ps1 8388608 32
```

纯软 OpenSSL：`$env:OPENSSL_ia32cap='0:0'` 后再跑 `bench_openssl`。cryptolib 的 `software` 行在 `bench_hw` 内强制软路径。

非对称：两侧各自 ops 循环，不共用上表 `rounds`。

---

## 摘要 / MAC（MiB/s，8 MiB × 32）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 纯软 | **183.2** | 123.1 | x64-asm-BMI2 **125.5** |
| SHA-256 SHA-NI | **802.9** | — | SHA-NI **774.6** |
| SHA-512 | **327.8** | 184.6 | x64-asm-BMI2 **181.8** |
| SM3 | **90.9** | 98.1 | x64-asm-BMI2 **101.6** |
| HMAC-SHA256 | **759.1** | 143.6 | SHA-NI **813.5** |

---

## 对称（MiB/s，8 MiB × 32）

### 硬件开启

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | ---: |
| AES-128-ECB | **2327.6** | 168.1 | AES-NI **2115.4** | ~1.1× |
| AES-128-CBC | **1047.6** | 129.1 | AES-NI **873.7** | ~1.2× |
| AES-128-CTR | **2211.3** | 122.6 | AES-NI **1445.2** | ~1.5× |
| AES-128-GCM | **2633.1** | 77.5 | AES-NI+PCLMUL **1108.2** | ~2.4× |
| AES-256-GCM | **2466.6** | 67.8 | AES-NI+PCLMUL **1075.5** | ~2.3× |
| SM4-CBC | **73.1** | 50.5（标量） | T-table **72.0** | ≈1× |
| SM4-CTR | **64.2** | 50.7（标量） | T-table **88.9** | 超 OpenSSL |
| SM4-GCM | — | 40.4（标量） | T-table **92.3** | — |

### AES 纯软（`OPENSSL_ia32cap=0:0`）

| 项目 | OpenSSL 纯软 | cryptolib software |
| --- | ---: | ---: |
| AES-128-ECB | **74.3** | 168.1 |
| AES-128-CBC | **195.6** | 129.1 |
| AES-128-CTR | **64.8** | 122.6 |
| AES-128-GCM | **58.0** | 77.5 |

---

## 非对称（ops/s，cryptolib 本趟；OpenSSL 另用 `openssl speed`）

| 算法 | cryptolib |
| --- | ---: |
| RSA-2048 sign / verify | 84.5 / 974.4 |
| ECDSA P-256 sign / verify | 666.5 / 478.5 |
| Ed25519 sign / verify | 441.7 / 216.4 |
| X25519 agree | 387.2 |
| ECDH P-256（pair） | 354.9 |
| SM2 sign / verify | 680.0 / 345.7 |
| SM2 KAP（A+B） | 123.6 |

---

## 解读要点

1. 只比较 **同 bulk、同 rounds、同机、Release** 的成对输出（本表：`8388608×32`）。
2. SHA-256 SHA-NI 约 **0.97×**；SM3 BMI2 可超过本机 OpenSSL SM3。
3. AES-NI：ECB/CBC 已接近；CTR/GCM 仍有约 **1.5–2.4×** 缺口。
4. 软 AES-GCM（nibble 表）本口径下可超过 OpenSSL 纯软。
5. SM4 无 ISA；T-table CTR 可超本机 OpenSSL。
