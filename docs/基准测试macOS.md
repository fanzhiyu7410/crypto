# 基准测试（macOS）

本机 **OpenSSL** 与 **cryptolib** 的成对性能对照。双方同一测量口径：固定块大小，墙钟 ≥ min_sec。  
macOS 无公开绑核 API，`-Pin` 设为 `QOS_CLASS_USER_INTERACTIVE`（倾向 P 核）。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-17 |
| 机型 / SoC | Apple M4 |
| CPU 架构 | arm64 |
| 内存 | 16 GiB |
| OS | macOS 27.2.1（Build 26B131） |
| OpenSSL | **4.1.0**（Homebrew `openssl@4`；系统 `/usr/bin/openssl` 为 LibreSSL，勿混用） |
| cryptolib | 0.3.0 **Release** |
| 口径 | bulk=16 MiB，min_sec=2.0（同次成对；`-Pin`） |
| 原始输出 | `build/bench_openssl_out.txt`、`build/bench_out.txt` |
| CPU 特征（sysctl） | AES / PMULL / SHA1 / SHA256 / SHA512 / SHA3 / DotProd / I8MM / BF16 / CRC32 / neon |
| cryptolib 加速 | Darwin `sysctl` 探测 → ARMv8 AES/PMULL/SHA2；ARMv8.2 SHA512/SHA3 ISA；SHA-512 回退 `sha512_arm64.S`；SM4 neon-aes |

## 对照方法

```bash
# 务必空载；优先 Homebrew OpenSSL 4
./tools/bench_pair.sh 16777216 2.0
```

## OpenSSL 原始结果

| 项目 | MiB/s 或 ops/s |
| --- | ---: |
| SHA-256 | 2995.8 |
| SHA-384 | 1693.4 |
| SHA-512 | 1639.6 |
| SHA3-256 | 1008.6 |
| SM3 | 479.6 |
| HMAC-SHA256 | 2982.3 |
| AES-128-ECB | 21709.9 |
| AES-128-CBC | 2803.4 |
| AES-128-CTR | 17361.5 |
| AES-128-GCM | 10667.2 |
| AES-192-CTR | 15335.7 |
| AES-192-GCM | 9902.6 |
| AES-256-CTR | 13691.2 |
| AES-256-GCM | 9085.5 |
| SM4-CBC | 141.9 |
| SM4-CTR | 166.0 |
| SM4-GCM | 182.9 |
| RSA-2048 sign | 3062.9 ops/s |
| ECDSA P-256 sign | 84969.1 ops/s |
| SM2 sign | 22100.8 ops/s |
| Ed25519 sign | 62290.8 ops/s |
| X25519 agree | 26710.9 ops/s |

## cryptolib 原始结果（加速路径）

| 项目 | 路径 | MiB/s 或 ops/s |
| --- | --- | ---: |
| SHA-256 | ARMv8-SHA2 | **2634.3** |
| SHA-384 | ARMv8-SHA512 | **1684.5** |
| SHA-512 | ARMv8-SHA512 | **1703.7** |
| SHA-512 | arm64-asm（关 ISA） | 676.4 |
| SHA-512 | software | 886.1 |
| SHA3-256 | ARMv8-SHA3 | 922.0 |
| SHA3-256 | software | **1030.1** |
| SM3 | software | 408.3 |
| HMAC-SHA256 | ARMv8-SHA2 | 2544.3 |
| AES-128-ECB | ARMv8-AES | **21191.6** |
| AES-128-CBC | ARMv8-AES | 1914.6 |
| AES-128-CTR | ARMv8-AES | **17823.2** |
| AES-128-GCM | ARMv8-AES+PMULL | **8016.9**（GHASH：pmull 直出 + H^1..16 聚合 + EOR3） |
| AES-256-CTR | ARMv8-AES | 13624.8 |
| AES-256-GCM | ARMv8-AES+PMULL | **6956.9** |
| SM4-CTR | neon-aes | 109.8 |
| RSA-2048 sign | software（内联 mont） | 2222.8 ops/s |
| ECDSA P-256 sign | Solinas C | 47388.4 ops/s |
| SM2 sign | Solinas C | 44450.5 ops/s |
| Ed25519 sign | software | 76424.8 ops/s |
| X25519 agree | fe64 C（默认） | 21137.6 ops/s |

## 对照与解读

| 项目 | OpenSSL | cryptolib | 约差 |
| --- | ---: | ---: | --- |
| SHA-256 | 2995.8 | 2634.3 | 0.88× |
| SHA-384 | 1693.4 | 1684.5 | **0.99×** |
| SHA-512 | 1639.6 | 1703.7 | **1.04×** |
| SHA3-256 | 1008.6 | 1030.1（soft 更快） | soft 1.02× / ISA 0.91× |
| AES-128-ECB | 21709.9 | 21191.6 | **0.98×** |
| AES-128-CTR | 17361.5 | 17823.2 | **1.03×** |
| AES-128-CBC | 2803.4 | 1914.6 | 0.68× |
| AES-128-GCM | 10478.1 | 8016.9 | **0.77×**（原 0.59×；仍优先） |
| AES-256-CTR | 13691.2 | 13624.8 | **1.00×** |
| AES-256-GCM | 9097.8 | 6956.9 | **0.76×** |
| SM4-CTR | 166.0 | 109.8 | 0.66× |
| RSA-2048 sign | 3062.9 | 2222.8 | 0.73× |
| P-256 sign | 84969.1 | 47388.4 | 0.56× |
| SM2 sign | 22100.8 | 44450.5 | **2.01×** |
| Ed25519 sign | 62290.8 | 76424.8 | **1.23×** |
| X25519 agree | 26710.9 | 21137.6 | 0.79× |

### 结论（本轮）

1. **Darwin 探测已打通**：AES / PMULL / SHA2 / SHA512 / SHA3 均在 M4 上运行时启用。
2. **SHA-512 ISA 首次在真机验证**：约 **1704 MiB/s**，略超 OpenSSL（1.04×）；旧 OpenSSL 风格 5 寄存器序列在 M4 上算错，已换成 Mbed TLS 式 4 寄存器轮换。
3. **SHA3 ISA 在 M4 上慢于软实现**（922 vs 1030）；后续可考虑运行时择优，或重写 θ/χ 调度。
4. **AES-ECB/CTR 已与 OpenSSL 持平**；**GCM 已从 0.59× 提到 0.77×**（仍落后）；CBC（0.68×）次之。
5. **P-256 sign 约 0.56× OpenSSL**（Apple 硅上 OpenSSL 很强）；SM2 / Ed25519 已领先。
6. C 级 CTR∥GHASH 融合在 M4 上实测更慢（与 OoO 已重叠、指令槽不足的结论一致）；再提 GCM 需 OpenSSL 风格 asm 排布。

### 后续优先（Apple Silicon）

1. AES-GCM：asm 级 8/16 路 CTR+GHASH 排布（目标逼近 OpenSSL ~10 GiB/s）。
2. AES-CBC：减少 IV 转发与轮密钥重载（延迟受限，预期 <1.3×）。
3. SHA3：ISA 慢于 soft → 择优或重调度。
4. X25519 / P-256：汇编级域运算（对标 OpenSSL）。
5. SM4：neon-aes 在 M4 上收益有限，评估是否换策略。
