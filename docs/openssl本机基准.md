# OpenSSL 本机基准（对照用）

记录本机 OpenSSL 与 cryptolib `bench_hw` 实测结果，便于对照。  
**勿与不同机器/不同 OpenSSL 构建的数字直接混比。**

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-10 |
| OpenSSL | 3.5.9（Library: OpenSSL 3.5.9 29 Sep 2026） |
| OS | Windows 10（win32 10.0.26300） |
| 选项 | `bn(64,64)` |
| 编译器 | MSVC `cl.exe` `/O2`（官方/发行构建） |
| 并行 | 单进程（未加 `-multi`） |
| 时长 | `-seconds 3` |
| CPU 特性 | AES-NI / SHA-NI / PCLMUL 等可用（见各段 `CPUINFO`） |

复现命令示例：

```powershell
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue

openssl speed -seconds 3 rsa2048 ecdsap256
openssl speed -seconds 3 ed25519 ecdhx25519
openssl speed -seconds 3 sha256
openssl speed -seconds 3 sha512
openssl speed -seconds 3 -evp SM3

openssl speed -seconds 3 -evp aes-128-ecb
openssl speed -seconds 3 -evp aes-128-cbc
openssl speed -seconds 3 -evp aes-128-ctr
openssl speed -seconds 3 -evp aes-128-gcm
openssl speed -seconds 3 -evp aes-256-gcm

openssl speed -seconds 3 -evp sm4-cbc
openssl speed -seconds 3 -evp sm4-ctr
openssl speed -seconds 3 -evp sm4-ecb

# 纯软 AES（关闭 AES-NI 等）
$env:OPENSSL_ia32cap = '0:0'
openssl speed -seconds 3 -evp aes-128-ctr
openssl speed -seconds 3 -evp aes-128-gcm
Remove-Item Env:OPENSSL_ia32cap
```

说明：本机 OpenSSL 对 `-evp` **一次只传一个算法名**更稳妥；多个名字时若有一个无法解析会整段失败。

cryptolib 复现：

```powershell
cmake --build build --target bench_hw
.\build\examples\bench_hw.exe
```

## 非对称（ops/s）— OpenSSL

| 算法 | sign/s 或 op/s | verify/s | keygen/s | 备注 |
| --- | ---: | ---: | ---: | --- |
| RSA-2048 | 2082.7（sign） | 35994.6 | ~14.7（signature keygen） | `rsa2048` |
| ECDSA P-256 | 26090.1 | 9492.6 | — | `ecdsap256` |
| Ed25519 | 15257.1 | 5925.1 | — | `ed25519` |
| X25519 ECDH | 20998.8 | — | — | `ecdhx25519` |

原始摘要行：

```
rsa  2048 bits 0.000480s 0.000028s 0.000031s 0.000523s   2082.7  35994.6  32632.6   1910.8
 256 bits ecdsa (nistp256)   0.0000s   0.0001s  26090.1   9492.6
 253 bits ecdh (X25519)   0.0000s  20998.8
 253 bits EdDSA (Ed25519)   0.0001s   0.0002s  15257.1   5925.1
```

## 摘要（kB/s，OpenSSL 输出单位）

对照 cryptolib 大块吞吐时，优先看 **8192** / **16384** 列。

### SHA-256（硬件加速开启）

| 16 B | 64 B | 256 B | 1024 B | 8192 B | 16384 B |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 32596 | 121427 | 343849 | 724100 | **950995** | **1029202** |

### SHA-512

| 16 B | 64 B | 256 B | 1024 B | 8192 B | 16384 B |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 19132 | 77893 | 176589 | 307631 | **423036** | **443331** |

### SM3（`-evp SM3`）

| 16 B | 64 B | 256 B | 1024 B | 8192 B | 16384 B |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 14902 | 38342 | 74970 | 88109 | **105472** | **108755** |

## 对称：AES（硬件加速开启，kB/s）

| 算法 | 16 B | 64 B | 256 B | 1024 B | 8192 B | 16384 B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AES-128-ECB | 570492 | 2174759 | 4724502 | 7173597 | **7476315** | **8163441** |
| AES-128-CBC | 595329 | 1307860 | 1480334 | 1592046 | **1648565** | **1607372** |
| AES-128-CTR | 501069 | 1476890 | 3438981 | 5867918 | **6548357** | **6648543** |
| AES-128-GCM | 49722 | 194404 | 721474 | 1943017 | **6524742** | **7770989** |
| AES-256-GCM | 50064 | 192277 | 706277 | 1920611 | **6288518** | **8071774** |

## 对称：SM4（软件实现，kB/s）

| 算法 | 16 B | 64 B | 256 B | 1024 B | 8192 B | 16384 B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SM4-CBC | 87495 | 91962 | 92389 | 98596 | **97532** | **102607** |
| SM4-CTR | 85126 | 91524 | 104503 | 99189 | **90101** | **88875** |
| SM4-ECB | 94830 | 97494 | 101296 | 100903 | **97646** | **97067** |

## 对称：AES 纯软（`OPENSSL_ia32cap=0:0`，kB/s）

| 算法 | 16 B | 64 B | 256 B | 1024 B | 8192 B | 16384 B |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AES-128-CTR | 99357 | 103728 | 97579 | 114874 | **97164** | **106193** |
| AES-128-GCM | 17288 | 40797 | 75320 | 80390 | **85938** | **87921** |

## cryptolib `bench_hw` 快照（2026-12-10）

来源：`.\build\examples\bench_hw.exe`，bulk=8 MiB，rounds=3。  
实现要点：AES-NI/SHA-NI/PCLMUL；SM4 T 表；ECC/SM2 为 Jacobian + 域 Montgomery + 固定基 G 表 + 双标量验签；RSA 为 mont + 滑动窗口。

### 非对称（ops/s）

| 算法 | keygen | sign | verify / agree |
| --- | ---: | ---: | ---: |
| RSA-2048 PKCS1v15 | 0.7 | 32.7 | 281.7 |
| ECDSA P-256 | 150.5 | 275.3 | 169.8 |
| SM2 | 324.8 | 225.2 | 163.8 |
| Ed25519 | 95.3 | 100.9 | 50.5 |
| ECDH P-256（pair） | — | — | 109.0 |
| X25519（pair） | — | — | 82.7 |
| SM2 KAP（A+B） | — | — | 45.0 |

### 摘要 / 对称（MiB/s）

| 项目 | software | 加速路径 |
| --- | ---: | --- |
| SHA-256 | 29.9 | SHA-NI 215.3 |
| SHA-512 | 48.2 | n/a |
| SM3 | 30.6 | n/a |
| HMAC-SHA256 | 27.9 | — |
| AES-128-ECB | 4.8 | AES-NI 162.1（~34×） |
| AES-128-CBC | 4.6 | AES-NI 96.0（~21×） |
| AES-128-CTR | 4.3 | AES-NI 86.4（~20×） |
| AES-128-GCM | 2.7 | AES-NI+PCLMUL 48.1（~18×） |
| AES-256-GCM | 2.2 | AES-NI+PCLMUL 44.1（~20×） |
| SM4-CBC / CTR / GCM | 30.7 / 29.6 / 5.2 | T-table（无 ISA） |

## 与 OpenSSL 粗对照（同机）

单位：非对称为 ops/s；对称/摘要吞吐约 MiB/s（OpenSSL `k` ≈ 1000 B/s，粗算）。

| 项目 | OpenSSL（约） | cryptolib（约） | 约差 |
| --- | ---: | ---: | ---: |
| RSA-2048 sign | 2100 | 33 | ~64× |
| RSA-2048 verify | 36000 | 282 | ~128× |
| ECDSA P-256 sign | 26100 | 275 | ~95× |
| ECDSA P-256 verify | 9500 | 170 | ~56× |
| Ed25519 sign | 15300 | 101 | ~151× |
| X25519 agree | 21000 | 83 | ~253× |
| SHA-256 | ~930 @8K | 215（SHA-NI）/ 30（软件） | ~4× / ~31× |
| SHA-512 | ~410 @8K | 48（软件） | ~9× |
| SM3 | ~100 @8K | 31（软件） | ~3× |
| AES-128-CTR HW | ~6400 @8K | 86 | ~74× |
| AES-128-CTR soft | ~95 @8K | 4.3 | ~22× |
| SM4-CTR | ~88 @8K | 30（T 表） | ~3× |

### ECC 演进（同机 cryptolib，便于看优化收益）

| 阶段 | ECDSA sign | ECDSA verify | 说明 |
| --- | ---: | ---: | --- |
| 仿射 + 逐步模逆 | ~8.5 | ~4.5 | 优化前 |
| Jacobian + Mont + 窗口 | ~259 | ~125 | `9bb7cdc` |
| + 固定基 G 表 + 双标量验签 | **~275** | **~170** | `c91f428`（本快照） |

## 解读要点

1. **同机对照才有意义**；OpenSSL 数字是高度优化后的上限参考，不是「算法理论速度」。
2. cryptolib AES 软件远慢于 OpenSSL 纯软，主要因实现形态（朴素轮 vs 查表/汇编），不代表 AES 算法本身更慢。
3. 纯软场景下 OpenSSL 的 **SM4 ≈ AES-128-CTR**（约 90–100 MB/s）；本库 SM4 T 表约 30 MiB/s，差距约 3×，小于 AES 软路径差距。
4. ECC/SM2 经 Jacobian/Mont/窗口/固定基/双标量后已从个位数 ops/s 提到数百；相对 OpenSSL 仍约 **50–100×**，后续可做曲线专用约化与更大 comb 表。
5. RSA 仍主要吃通用大数；OpenSSL 有 `bn(64,64)` 汇编路径。

## 更新记录

| 日期 | 说明 |
| --- | --- |
| 2026-12-10 | 初版：完整非对称 / 摘要 / AES·SM4 / AES 纯软 |
| 2026-12-10 | 刷新 cryptolib `bench_hw` 快照与对照表（含 ECC 三阶段演进） |
