# 优化方案（Windows / x86-64）

目标机：Intel i7-11700（Rocket Lake）。数字见 [`基准测试windows.md`](基准测试windows.md)，本文只讲
瓶颈在哪、为什么这样改、哪些路走不通、还剩什么。同一份代码也用于 Linux x86-64（CI 覆盖 GCC，本地验证过 Clang）。

## 1. 原则

1. **先找关键路径，再写代码。** 链式算法（CBC 加密、哈希轮函数）受延迟限制，加宽向量没用；
   可并行算法（CTR、GCM、ECB）受端口和内存带宽限制，要做的是填满端口。
2. **运行时分派。** 所有加速路径由 `cl_cpu_features()` 决定，条件不足时回退到 C 实现；
   `cl_cpu_features_override()` 可强制走任一路径，用于差分测试与基准的 software 列。
3. **每条路径都与软件实现逐字节比对**（`digest.all_paths_match_soft`、`stream.cipher_all_paths_inplace` 等）。
4. **只认同机成对数据。** 与 OpenSSL 相同块大小、相同计时方式，三轮取中位数。

## 2. 微架构依据（Rocket Lake 实测）

| 现象 | 对设计的影响 |
| --- | --- |
| 512 位指令在途时，p1 的向量单元停用 | 指令以 3 端口逻辑运算为主时，ymm 反而快于 zmm |
| ANDN、xmm 旋转每拍 2 条 | SHA-512 轮函数放进 xmm 可行 |
| 循环展开过大会溢出 uop 缓存 | SHA-512 按 16 轮循环，不做 80 轮全展开 |
| 表跨 64 字节缓存行有额外代价 | W+K 表手动 64 字节对齐 |

## 3. 已落地

### 3.1 摘要

| 算法 | 文件 | 做法 |
| --- | --- | --- |
| SHA-256 | `sha256_x64.S` | SHA-NI；无 SHA-NI 时用 BMI2 汇编 |
| SHA-384/512 | `sha512_x86.c` | 推翻原全展开汇编。两个连续分组放进 ymm 的两个通道同时做消息扩展；AVX-512VL 下轮函数在 xmm 中用 `vprorq` + `vpternlogq`，AVX2 下用 BMI2 标量轮。由约 0.65× OpenSSL 提升到领先 |
| SHA3 | `keccak_f1600_avx2.S` | AVX2 |
| SM3 | `sm3_x64.S` | BMI2；消息扩展与轮函数交织，布尔函数拆成两个不相交项并入加法链，少一级依赖 |

### 3.2 对称

| 算法 | 文件 | 做法 |
| --- | --- | --- |
| AES-CBC 加密 | `aes.c` | 把末轮密钥并入下一块明文（`p ^ rk0 ^ rk_last`），关键路径只剩 AESENC；按 10/12/14 轮特化 |
| AES-ECB/CTR | `aes_vaes.c` | VAES 512 位多块并行 |
| AES-GCM | `aes_vaes.c` | 512 字节窗口，8×zmm AES 与 8 组 GHASH 逐轮交织，整窗只约化一次；加密哈希上一窗密文，解密先读后写，因此就地操作安全 |
| SM4 | `sm4_avx512.c`、`sm4_avx2.c` | GFNI 仿射求 S 盒，16/8 块并行；单块与 CBC 加密走 T 表（实测快于向量，但有时序侧信道） |

### 3.3 非对称

| 算法 | 文件 | 做法 |
| --- | --- | --- |
| RSA | `mont_ifma.c`、`mont_ifma_dual40.c` | AVX-512 IFMA，2^52 进制；CRT 两半交织成双流 |
| P-256 / SM2 域运算 | `fe256_x86.h` | 两个素数最低肢都是 2^64−1，故 n0=1，约化只需移位和加减，不用乘法 |
| 曲线模逆 | `modinv64.c` | 常数时间 safegcd，替代费马小定理与二进制 EGCD |
| 秘密标量乘 | `ct_scalar.inc.h`、`ct_select.c` | 常数时间，见 3.4 |
| 验签 | `fe256.c`、`fe384.c`、`fe521.c` | 标量公开：G 用 8 位有符号窗直接下标表，公钥用 256 项 comb |
| P-384 / P-521 模加减 | `limb_x86.h` | `sbb` 链 + `cmovc`，无分支；GCC 对 `__int128` 循环生成的借位代码慢约 10% |
| X25519 | `x25519_fe64.c` | MULX + ADCX/ADOX 双进位链；把互不依赖的乘法排成相邻，让乱序窗口同时推进两条链 |

### 3.4 常数时间标量乘

签名、密钥生成、密钥协商和 SM2 加解密共用一个例程，三条曲线文件各包含一次：

1. 标量 k 为偶数时换成 n−k，最后按掩码取反，于是总能写成固定个数的非零奇数 digit。每个窗口恰好一次加法，没有零窗可跳。
2. 取表项时用 AVX2 / SSE2 / NEON 扫描整行，访问地址与 digit 无关。
3. 模加减、Montgomery 末尾的条件减、阶上的 r·d+e 与 k−r·d 都用掩码选择。掩码经过编译屏障：没有屏障时，clang 会把 `fe_add` 的掩码还原成条件跳转。

| 场景 | 窗宽 | 表 | 倍点次数（256 位） |
| --- | --- | --- | --- |
| 固定基 G | 6 位（P-384 为 7 位） | 每窗一行，P-256 共 88 KiB | 0 |
| 对端公钥，重复使用 | 5 位 | 13 行 × 16 项，缓存在密钥里 | 15 |
| 一次性点 | 5 位 | 1 行 × 16 项 | 255 |

代价（改动前后与 OpenSSL 的比值相比）：P-256 签名和密钥生成慢约 27–29%，ECDH 慢约 16%；
P-384 基本不变，P-521 慢约 10–20%。主要原因是固定基的窗宽从 8 位减到 6 位，加法从 32 次增加到 43 次。
P-256 改用 7 位窗能少 6 次加法，但扫描的表更大，实测没有收益。

### 3.5 公共开销

- `cl_secure_zero` 由逐字节 volatile 写改为 `memset` + 编译屏障，小消息普遍受益。
- PBKDF2 的口令只扩展一次，之后直接复制内外层状态。

## 4. 试过但放弃

| 方案 | 原因 |
| --- | --- |
| SHA-512 用 zmm 4 分组并行 | p1 停用，慢于 ymm 2 分组 |
| SHA-512 80 轮全展开 | 溢出 uop 缓存 |
| P-256/SM2 用 Solinas 约简 | 慢于利用 n0=1 的 Montgomery，代码已删除 |
| SM4 单块用 xmm GFNI | 两次仿射的延迟高于 L1 查表 |

## 5. 剩余工作

| 优先级 | 项目 | 说明 |
| --- | --- | --- |
| 高 | RSA 私钥窗口查表常数时间化 | 窗口下标仍依赖秘密指数。改为扫描整张窗口表，并用 `CRYPTOLIB_CTGRIND` 验证 |
| 中 | RSA-2048 签名 | n52=20 双流的约化与窗口参数还有调整余地 |
| 中 | 小包 AES-GCM | 每次调用都重建 H 的幂表；可缓存在密钥上下文，或按长度只建所需部分 |
| 低 | P-384 / P-521 | 改用 `cl_modinv64` 求逆，并补专用域乘；目前已数倍于 OpenSSL |

## 6. 验证

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release; cmake --build build
.\build\tests\cryptolib_tests.exe
# 机器空载，各跑三轮
1..3 | % { .\build\examples\bench_openssl.exe 16777216 1.0 > build\ossl$_.txt
           .\build\examples\bench_hw.exe 16777216 1.0 > build\hw$_.txt }
python tools\bench_table.py --hw build\hw1.txt build\hw2.txt build\hw3.txt `
    --ossl build\ossl1.txt build\ossl2.txt build\ossl3.txt
```

内存与未定义行为检查（Linux）：`cmake -DCRYPTOLIB_SANITIZE=ON` 后运行单测。

常数时间检查（Linux，需要 valgrind）。库内把私钥和 nonce 标成“未初始化”，memcheck 会报告依赖它们的分支和下标：

```bash
cmake -S . -B build-ct -DCRYPTOLIB_CTGRIND=ON -DCMAKE_C_FLAGS=-g
cmake --build build-ct --target ctgrind_ecc
valgrind --error-exitcode=9 build-ct/tests/ctgrind_ecc
```
