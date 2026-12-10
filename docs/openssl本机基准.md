# OpenSSL 本机基准（对照用）

记录本机 OpenSSL 实测结果，便于与 `examples/bench_hw`（cryptolib）对照。  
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

## 非对称（ops/s）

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

## 与 cryptolib（同机、约同时段）粗对照

cryptolib 来源：`bench_hw`，bulk=8 MiB，rounds=3（2026-12-10）。单位换算时 OpenSSL 的 `k` ≈ 1000 字节/秒，下表吞吐列统一写成约 **MiB/s**（粗算，非严格 IEC）。

| 项目 | OpenSSL（约） | cryptolib（约） | 备注 |
| --- | ---: | ---: | --- |
| RSA-2048 sign | 2100 /s | 39 /s | 大数/汇编差距 |
| RSA-2048 verify | 36000 /s | 356 /s | 同上 |
| ECDSA P-256 sign | 26000 /s | 8.5 /s | 同上 |
| Ed25519 sign | 15000 /s | 103 /s | 同上 |
| X25519 | 21000 /s | 75 /s | 同上 |
| SHA-256 | ~930 MiB/s @8K | ~201 MiB/s（SHA-NI） | OpenSSL 多块/汇编更强 |
| SHA-512 | ~410 MiB/s @8K | ~39 MiB/s（软件） | cryptolib 无有效 AVX2 路径 |
| SM3 | ~100 MiB/s @8K | ~21 MiB/s | 双方均为软件为主 |
| AES-128-CTR HW | ~6400 MiB/s @8K | ~106 MiB/s | OpenSSL 多块 AES-NI |
| AES-128-CTR soft | ~95 MiB/s @8K | ~5 MiB/s | cryptolib AES 软路径为朴素轮函数 |
| SM4-CTR | ~88 MiB/s @8K | ~32 MiB/s（T 表） | 同为软件；OpenSSL 更快 |

## 解读要点

1. **同机对照才有意义**；OpenSSL 数字是高度优化后的上限参考，不是「算法理论速度」。
2. cryptolib AES 软件远慢于 OpenSSL 纯软，主要因实现形态（朴素轮 vs 查表/汇编），不代表 AES 算法本身更慢。
3. 纯软场景下 OpenSSL 的 **SM4 ≈ AES-128-CTR**（约 90–100 MB/s），与「关 AES-NI 后 SM4 并不必然慢一个数量级」的常见结论一致。
4. cryptolib 的 AES-NI/SHA-NI/PCLMUL 路径正确启用后，相对本库 soft 有数量级提升；与 OpenSSL HW 仍有差距属预期。

## 更新记录

| 日期 | 说明 |
| --- | --- |
| 2026-12-10 | 初版：完整非对称 / 摘要 / AES·SM4 / AES 纯软 |
| 2026-12-10 | cryptolib ECC 改为 Jacobian + 域 Montgomery + 4-bit 窗口标量乘后，请用新 `bench_hw` 刷新「粗对照」表中 ECDSA/SM2/ECDH 行 |
