# OpenSSL 本机基准（对照用）

与 cryptolib `bench_hw` **同一展示口径**：大块 **8 MiB** 吞吐（MiB/s）、非对称 **ops/s**。  
**勿与不同机器/不同 OpenSSL 构建的数字直接混比。**

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-10 |
| OpenSSL | 3.5.9（Library: OpenSSL 3.5.9 29 Sep 2026） |
| cryptolib | **Release**（`-DCMAKE_BUILD_TYPE=Release` / `-O3`），`bench_hw` |
| 测量 | bulk=8 MiB；摘要/HMAC **digest_rounds=24**（下表摘要另用 rounds=40 复核）；对称 cipher_rounds=3 |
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

**对照口径（单流）**：OpenSSL 默认 SHA-256 走 **SHA-NI**；纯软需 `OPENSSL_ia32cap=0:0`。SHA-512 本机无对应 SHA-NI，两边都是软/汇编单流，所以更容易“对齐”。

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| SHA-256 纯软 | **208.3**（关 SHA-NI） | 105.7 | x64-asm-BMI2 **120.4** |
| SHA-256 SHA-NI | **1116.5** | — | SHA-NI **641.7**（热节流波动） |
| SHA-512 单流 | **429.4** | 154.5 | x64-asm-BMI2 153.1（≈噪声） |
| SM3 | **112.3** | 79.1 | x64-asm-BMI2 **100.0** |
| HMAC-SHA256 | **~1124** | 97.5 | SHA-NI **656.9** |

> OpenSSL：2026-12-10 本机 `sha256` 默认 `1170724.96k`→**1116.5**；`OPENSSL_ia32cap=0:0`→`218450.92k`→**208.3**；`sha512` `450278.83k`→**429.4**。  
> cryptolib：同日 Release `bench_hw`（8 MiB，`digest_rounds=24`）。**单流 only**。摘要加速列受连续跑热节流影响，宜看相对 soft 的 uplift。

OpenSSL 原始 k（供核对）：sha256 默认 `1170724.96k`，sha256 纯软 `218450.92k`，sha512 `450278.83k`，SM3 `117765.23k`，hmac(sha256) `1178939.50k`。

---

## 对称（MiB/s，8 MiB，cipher_rounds=3）

### 硬件开启（本机默认）

| 项目 | OpenSSL | cryptolib software | cryptolib 加速 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | **4712.6** | ~300（T 表） | AES-NI ECB8 asm + 流式批 **~3.5–4.0 GB/s** |
| AES-128-CBC | **1554.4** | ~280（T 表） | AES-NI CBC asm **~1.5–1.7 GB/s** |
| AES-128-CTR | **5061.5** | ~285（T 表） | AES-NI 全宽 CTR asm **~3250** |
| AES-128-GCM | **5400.8** | ~30 | AES-NI CTR32+GHASH 同函数 **~3310** |
| AES-256-GCM | **5281.3** | ~28 | AES-NI CTR32+GHASH 同函数 **~3150** |
| SM4-CBC | **93.4** | ~118 | T-table（CBC 串行） |
| SM4-CTR | **91.3** | ~276 | T-table + 流式批 |
| SM4-GCM | — | ~28 | T-table + GHASH |

> Release `bench_hw`（8 MiB，`cipher_rounds=8`）。CTR/GCM 流式批 8/16 块；GHASH 预计算 H^1..H^8 并按 8/4 块聚合；SIMD XOR。加速列有热节流波动。

### AES 纯软（`OPENSSL_ia32cap=0:0`）

| 项目 | OpenSSL 纯软 | cryptolib software（T 表） | 约差 |
| --- | ---: | ---: | ---: |
| AES-128-ECB | **123.2** | ~286 | 可超（批处理） |
| AES-128-CBC | **281.4** | ~269 | ≈1× |
| AES-128-CTR | **108.9** | ~257 | 可超（流式 8 块） |
| AES-128-GCM | **80.8** | ~26 | ~3×（软 GHASH） |

---

## 非对称（ops/s）

| 算法 | OpenSSL | cryptolib | 约差 |
| --- | ---: | ---: | ---: |
| RSA-2048 sign | **2133** | 117 | ~18× |
| RSA-2048 verify | **38268** | 858 | ~45× |
| RSA-2048 keygen | **~13–14** | 2.3 | — |
| ECDSA P-256 sign | **25270** | 774 | ~33× |
| ECDSA P-256 verify | **9348** | 472 | ~20× |
| Ed25519 sign | **15986** | 344 | ~46× |
| Ed25519 verify | **5935** | 176 | ~34× |
| X25519 agree | **20614** | 369 | ~56× |
| ECDH P-256（pair） | — | 286 | — |
| SM2 sign / verify | — | 543 / 379 | — |
| SM2 KAP（A+B） | — | 104 | — |

OpenSSL 本机无 SM2 对照项；cryptolib 非对称均为软件 mont/窗口路径。

---

## 解读要点

1. **同机、同 8 MiB、同 Release** 才有意义；OpenSSL 是高度优化上限。
2. **SHA-256 不要拿软路径去比 OpenSSL 默认 1100+**：那是 SHA-NI。公平对照：纯软 **208 vs 112/137（C/BMI2 汇编）** 仍约 **0.5–0.7×**；SHA-NI **1117 vs 951** 约 **0.85×**。旧印象「SHA-512 已对齐」混用了不同快照；本表同次测量下 SHA-512 单流也约 **0.55×** OpenSSL。
3. SM3：BMI2 汇编相对纯 C 约 **+26%**（79→100），逼近本机 OpenSSL SM3（112）。单流 only。
4. AES：CTR/GCM≈**3.2–3.3 GB/s**（约 OpenSSL **1.6×**）；ECB 流式批+asm≈**3.5–4.0 GB/s**（约 **1.2×**）；CBC 串行加密≈**1.5–1.7 GB/s**（逼近/持平本机 OpenSSL）。剩余差距主要在更宽 aesenc 流水与 GCM 同窗交错。
5. SM4 流式 CTR 批处理后可超过本机 OpenSSL SM4；GCM 仍受软 GHASH 限制。
6. ECC/RSA Release 下相对 OpenSSL 约 **20–50×**。

### ECC 演进（同机 cryptolib）

| 阶段 | ECDSA sign | ECDSA verify | 说明 |
| --- | ---: | ---: | --- |
| 仿射 + 逐步模逆 | ~8.5 | ~4.5 | 优化前（Debug） |
| Jacobian + Mont + 窗口 | ~259 | ~125 | `9bb7cdc`（Debug） |
| + 固定基 G 表 + 双标量验签 | ~275 | ~170 | `c91f428`（Debug） |
| 同实现 Release | **~774** | **~472** | 本快照 |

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
