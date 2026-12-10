# OpenSSL 本机基准（对照用）

与 cryptolib `bench_hw` **同一展示口径**：大块 **8 MiB** 吞吐（MiB/s）、非对称 **ops/s**。  
**勿与不同机器/不同 OpenSSL 构建的数字直接混比。**

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-10 |
| OpenSSL | 3.5.9（Library: OpenSSL 3.5.9 29 Sep 2026） |
| cryptolib | **Release**（`-DCMAKE_BUILD_TYPE=Release` / `-O3`），`bench_hw` |
| 测量 | bulk=8 MiB；摘要/HMAC **digest_rounds=24**；对称对照用 **cipher_rounds=24**（默认 3 时 ECB/CTR 过快、计时抖动大） |
| OS | Windows 10（win32 10.0.26300） |
| 选项 | OpenSSL `bn(64,64)`；MSVC `/O2` |
| 并行 | 单进程（未加 `-multi`） |
| 时长 | OpenSSL `-seconds 3` |
| CPU | AES-NI / SHA-NI / PCLMUL 等可用 |

> **对照务必用 Release。** Debug 下吞吐可差数倍～十余倍，数字没有对照意义。  
> 摘要/HMAC 的 SHA-NI 路径极快，**rounds=3 时总时长仅数十毫秒，数字抖动很大**；默认已改为 digest_rounds=24。

## 对照方法

两边都按 **8 MiB 缓冲区**测吞吐，避免 OpenSSL 默认多 blocksize 列不好比。

| | OpenSSL | cryptolib |
| --- | --- | --- |
| 吞吐 | `openssl speed -seconds 3 -bytes 8388608 …` | `.\build\examples\bench_hw.exe` |
| 单位 | 原始输出为 **1000 B/s 的 k**；文档换算为 **MiB/s** | 直接 **MiB/s**（\(1024^2\)） |
| 非对称 | `openssl speed -seconds 3 …` → **ops/s** | 同左 |

换算：

\[
\mathrm{MiB/s} = \frac{k \times 1000}{1024 \times 1024}
\]

复现：

```powershell
Remove-Item Env:OPENSSL_ia32cap -ErrorAction SilentlyContinue
$b = 8388608   # 8 MiB，与 bench_hw 一致

openssl speed -seconds 3 -bytes $b sha256
openssl speed -seconds 3 -bytes $b sha512
openssl speed -seconds 3 -bytes $b -evp SM3
openssl speed -seconds 3 -bytes $b -hmac sha256

openssl speed -seconds 3 -bytes $b -evp aes-128-ecb
openssl speed -seconds 3 -bytes $b -evp aes-128-cbc
openssl speed -seconds 3 -bytes $b -evp aes-128-ctr
openssl speed -seconds 3 -bytes $b -evp aes-128-gcm
openssl speed -seconds 3 -bytes $b -evp aes-256-gcm
openssl speed -seconds 3 -bytes $b -evp sm4-cbc
openssl speed -seconds 3 -bytes $b -evp sm4-ctr

# 纯软 AES（关 AES-NI 等）
$env:OPENSSL_ia32cap = '0:0'
openssl speed -seconds 3 -bytes $b -evp aes-128-ecb
openssl speed -seconds 3 -bytes $b -evp aes-128-cbc
openssl speed -seconds 3 -bytes $b -evp aes-128-ctr
openssl speed -seconds 3 -bytes $b -evp aes-128-gcm
Remove-Item Env:OPENSSL_ia32cap

openssl speed -seconds 3 rsa2048 ecdsap256 ed25519 ecdhx25519

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bench_hw
.\build\examples\bench_hw.exe
# 可选：.\build\examples\bench_hw.exe 8388608 24
```

说明：本机 OpenSSL 对 `-evp` **一次只传一个算法名**更稳妥。  
`bench_hw [bulk_bytes [rounds]]`：不传 rounds 时摘要/HMAC 默认 24、对称默认 3。

---

## 摘要 / MAC（MiB/s，8 MiB，digest_rounds=24）

**对照口径（单流）**：OpenSSL 默认 SHA-256 走 **SHA-NI**；纯软需 `OPENSSL_ia32cap=0:0`。

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 纯软 | **388.0**（关 SHA-NI） | 263.4 | x64-asm-BMI2 **315.8** |
| SHA-256 SHA-NI | **1677.9** | — | SHA-NI **1644.5** |
| SHA-512 单流 | **757.0** | 473.5 | x64-asm-BMI2 **436.0** |
| SM3 | **185.9** | 180.6 | x64-asm-BMI2 **227.4** |
| HMAC-SHA256 | **1685.1** | 294.4 | SHA-NI **1590.6** |

> 同次复测 2026-12-10 晚：OpenSSL `-seconds 3 -bytes 8MiB`；cryptolib `bench_hw 8388608 24`。**单流 only**。

OpenSSL 原始 k：sha256 `1759419.35k`，sha256 纯软 `406891.64k`，sha512 `793760.76k`，SM3 `194968.91k`，hmac(sha256) `1766954.27k`。

---

## 对称（MiB/s，8 MiB；cryptolib **cipher_rounds=24**）

### 硬件开启（本机默认）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 | 约差 |
| --- | ---: | ---: | ---: | ---: |
| AES-128-ECB | **10425.4** | 355.2 | AES-NI **6875.4** | ~1.5× |
| AES-128-CBC | **1953.2** | 291.7 | AES-NI **1737.9** | ~1.1× |
| AES-128-CTR | **9419.1** | 288.6 | AES-NI **4317.3** | ~2.2× |
| AES-128-GCM | **10780.3** | soft GHASH 表 **~80–110** | AES-NI+PCLMUL **~2.3–3.1 GB/s** | HW ~3–4×；软逼近 OpenSSL 软(~142) |
| AES-256-GCM | **11792.4** | soft GHASH 表 **~70–100** | AES-NI+PCLMUL **~2.1–2.8 GB/s** | 同上 |
| SM4-CBC | **121.1** | 标量 S 盒 **~50–95** | T-table **~120** | ≈持平 OpenSSL |
| SM4-CTR | **124.6** | 标量 **~50–95** | T-table 4/8 路 **~250–300** | 超 OpenSSL |
| SM4-GCM | — | 标量+软 GHASH **~40–65** | T-table+软 GHASH **~100–230** | 受 GHASH/热节流影响 |

> OpenSSL 原始 k：ECB `10931852.57k`，CBC `2048063.11k`，CTR `9876674.11k`，GCM-128 `11303950.53k`，GCM-256 `12365256.78k`，SM4-CBC `127001.72k`，SM4-CTR `130666.99k`。  
> 默认 `cipher_rounds=3` 时 ECB/CTR 墙钟过短，数字易虚高；上表以 rounds=24 为准。

### AES 纯软（`OPENSSL_ia32cap=0:0`）

| 项目 | OpenSSL 纯软 | cryptolib software（T 表） | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | **188.9** | 355.2 | 可超（批处理） |
| AES-128-CBC | **430.7** | 291.7 | OpenSSL 更快 |
| AES-128-CTR | **173.4** | 288.6 | 可超 |
| AES-128-GCM | **142.1** | ~80–110（nibble 表） | ~1.3–1.8× |

---

## 非对称（ops/s）

| 算法 | OpenSSL | cryptolib | 约差 |
| --- | ---: | ---: | ---: |
| RSA-2048 sign | **3780.8** | 208.2 | ~18× |
| RSA-2048 verify | **62980.1** | 2128.4 | ~30× |
| RSA-2048 keygen | **~26** | 5.3 | — |
| ECDSA P-256 sign | **48985.5** | 1942.4 | ~25× |
| ECDSA P-256 verify | **17386.3** | 1194.9 | ~15× |
| Ed25519 sign | **30114.4** | 989.2 | ~30× |
| Ed25519 verify | **11055.7** | 502.1 | ~22× |
| X25519 agree | **35253.2** | 840.7 | ~42× |
| ECDH P-256（pair） | — | 803.2 | — |
| SM2 sign / verify | — | 1685 / 1113 | — |
| SM2 KAP（A+B） | — | 188.2 | — |

OpenSSL 本机无 SM2 对照项；cryptolib 非对称均为软件 mont/窗口路径。

---

## 解读要点

1. **同机、同 8 MiB、同 Release** 才有意义；本表为 2026-12-10 晚同次复测。
2. SHA-256 SHA-NI：**1678 vs 1645**，约 **0.98×**，基本对齐；纯软仍约 **0.7–0.8×**（388 vs 264/316）。
3. SM3 BMI2：**227** 已超过本机 OpenSSL SM3（**186**）。
4. AES：CBC 约 **0.9×**；ECB/CTR 仍有缺口；GCM 硬件约 **0.25–0.3×**（同窗交错）。软 GCM 经 nibble 预表由 ~30 提到 **~80–110**，接近 OpenSSL 软(~142)。
5. SM4：无 ISA；bench 分标量 S 盒 vs T-table。CTR T-table 可超本机 OpenSSL；GCM 随软 GHASH 一起提升。
6. ECC/RSA 相对 OpenSSL 约 **15–40×**。

### ECC 演进（同机 cryptolib）

| 阶段 | ECDSA sign | ECDSA verify | 说明 |
| --- | ---: | ---: | --- |
| 仿射 + 逐步模逆 | ~8.5 | ~4.5 | 优化前（Debug） |
| Jacobian + Mont + 窗口 | ~259 | ~125 | `9bb7cdc`（Debug） |
| + 固定基 G 表 + 双标量验签 | ~275 | ~170 | `c91f428`（Debug） |
| 同实现 Release（本复测） | **~1942** | **~1195** | `bench_hw … 24` |

## 更新记录

| 日期 | 说明 |
| --- | --- |
| 2026-12-10 | 初版：完整非对称 / 摘要 / AES·SM4 / AES 纯软（多 blocksize） |
| 2026-12-10 | 改为与 `bench_hw` 相同：`-bytes 8MiB`、统一 MiB/s / ops/s 并排对照 |
| 2026-12-10 | 纠正为 **Release**；HMAC 补 SHA-NI；SHA-256 多块 SHA-NI |
| 2026-12-10 | 摘要默认 digest_rounds=24；刷新稳定数并注明 HMAC≈SHA-256（SHA-NI） |
| 2026-12-10 | SHA-2 软件压缩改为寄存器换名轮宏；摘要表按 rounds=40 复核 |
| 2026-12-10 | 尝试 SHA-512 BMI2-RORX；确认无稳定收益后关闭（与 AVX2 占位一并禁用） |
| 2026-12-10 | SHA-512 自研 x64 汇编（BMI2 RORX）；步骤1单流对比后再做多缓冲 |
| 2026-12-10 | SHA-512 双缓冲交错（步骤2）：正确，本机相对 2×顺序无吞吐收益 |
| 2026-12-10 | SHA-512 4 路 AVX2 多缓冲：曾有批量收益；按单流需求从 bench/文档对照中撤下 |
| 2026-12-10 | 澄清 SHA-256：OpenSSL 默认=SHA-NI(~1117)，纯软(~208)；补 BMI2 汇编单流（~137）；去掉 mb2/mb4 bench；同次复测刷新表 |
| 2026-12-10 | SHA-256 单流再攻：BMI2 汇编改为环形 W[16]+跨块寄存器驻留+ANDN；手写 SHA-NI 汇编因正确性未过关仍用 C intrinsics |
| 2026-12-10 | SM3 BMI2 汇编单流；AES T 表软路径 + AES-NI 4 路 blocks；SM4 四路交错；刷新对照表 |
| 2026-12-10 | AES-NI 8 路；CTR/GCM 流式批 8 块（修复未走 encrypt_blocks）；GHASH PCLMUL 4 块聚合 |
| 2026-12-10 | SIMD XOR；CTR/GCM 批至 16 块；GHASH 预计算 H^1..H^8 与 8 块聚合；GCM≈0.9–1.0 GB/s |
| 2026-12-10 | AES-NI 专用 CTR/CTR32 xor；GCM 走 CTR32+GHASH 同批；GHASH 输入改 SSSE3 字节逆序；CTR≈1.5 GB/s |
| 2026-12-10 | GHASH 多块改为未约化 256-bit 累加后单次 reduce；计数器 SIMD 填充；GCM≈1.2 GB/s |
| 2026-12-10 | 自研 AES-NI CTR32 8 路汇编（`aesni_ctr32_x64.S`）；GCM≈2.4 GB/s |
| 2026-12-10 | 全宽 CTR 8 路 + `cl_aesni_gcm_crypt8`（CTR32+GHASH 同函数，`aesni_ctr_gcm_x64.S`）；CTR≈3.25 GB/s、GCM≈3.3 GB/s |
| 2026-12-10 | ECB/CBC：流式整块批处理 + `aesni_ecb_cbc_x64.S`；ECB≈3.5–4.0 GB/s、CBC≈1.5–1.7 GB/s |
| 2026-12-10 | 同机重测 OpenSSL 3.5.9 + `bench_hw 8388608 24`；刷新全文对照表（对称改用 rounds=24） |
| 2026-12-10 | 软 GHASH nibble 预表；SM4 标量/T-table 双路径 + rk_dec + 4/8 路 |
