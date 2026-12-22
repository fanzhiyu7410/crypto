# 优化方案（macOS / Apple Silicon）

数字见 [`基准测试macOS.md`](基准测试macOS.md)。通用的 arm64 部分（RSA、P-256、SM2、X25519、safegcd）与
[`优化方案android.md`](优化方案android.md) 共用代码，本文只讲 Apple 核特有的内容。

本项目没有 Mac 实机，验证和测量都通过 GitHub Actions 的 `macos-latest`（虚拟化的 Apple M1）完成。

## 1. 与 A75 的差别

| 项 | Cortex-A75 | Apple M 系列 | 影响 |
| --- | --- | --- | --- |
| 128 位 NEON 吞吐 | 约 1 条/拍 | 4 条管线 | 宽交织有效，A75 上“少一条指令”的取舍在这里不重要 |
| 扩展指令 | AES / PMULL / SHA1 / SHA2 | 另有 SHA512 / SHA3 | SHA-512、SHA3、GCM 走专用路径 |
| 乱序窗口 | 小 | 很大 | 8 路展开即可掩盖延迟，不必精细手工调度 |

## 2. 已落地

| 算法 | 文件 | 做法 |
| --- | --- | --- |
| AES-GCM | `aes_gcm_arm_eor3.c` | 与 A75 共用模板，8 块一组；三路异或用 EOR3，两块的 Karatsuba 中项打包进一个向量 |
| AES-CTR | `aes_arm.c`、`aes_gcm_arm_kernel.inc` | 多块并行，AESE 与 AESMC 写在同一条内联汇编里，保证能融合 |
| SHA-384/512 | `sha512_armv8.c` | SHA512 指令，4 寄存器轮换 |
| SHA3 | `sha3_armv8.c` | 重写：θ 用 EOR3/RAX1，θ 异或与 ρ 旋转合成 XAR，χ 用 BCAX，每轮约 76 条。旧版只用了 EOR3，因慢于 C 而在 Apple 上被关闭；新版比 C 快约 30%，已默认启用 |
| SM4 CTR/GCM | `sm4_neon.c` | 16 块并行，S 盒用仿射 + AESE |

## 3. 按核选择路径

**有某个扩展，不代表用它就更快。** Neoverse N2 也支持 SHA3 指令，但按一条管线计算每轮至少 76 拍，不如标量 C。
旧代码在这类核上默认启用指令版，只有 198 MiB/s，而 C 有 544 MiB/s（CI 实测）。
现在 `cl_keccak_armv8_available()` 只在 Apple 平台返回真。

运行时检测用 `sysctl hw.optional.arm.FEAT_*`。带 `+sha3` 的代码必须单独编译，原因见 Android 方案第 3 节。

## 4. 剩余工作

| 优先级 | 项目 | 说明 |
| --- | --- | --- |
| 高 | RSA 私钥窗口查表常数时间化 | 三个平台共同的问题，见 [`优化方案windows.md`](优化方案windows.md) 第 5 节 |
| 中 | SHA3 | 仍落后 OpenSSL。每个分组都要把 25 个字从内存读入再写回；改为整批处理、状态常驻寄存器可以省掉 |
| 中 | Neoverse 上的 AES-CTR、SHA-512 | N2 上约 0.92–0.94×，可加宽 CTR 交织、重排 SHA-512 消息扩展 |
| 中 | P-521 域乘 | 目前是通用 Montgomery。改用 2^521−1 的特殊形式可以大幅减少乘法；N2 上密钥生成只有 OpenSSL 的 0.70× |
| 低 | P-384 / P-521 模加减 | arm64 上仍是 `__int128` 循环，N2 上验签慢了 4–7%；可仿照 `limb_x86.h` 写 `sbcs` + `csel` |
| — | M2 及更新机型实测 | CI 只有 M1；新机型的结论需要实机确认 |

## 5. 验证

```bash
# 本地 Mac
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build
./build/tests/cryptolib_tests
./tools/bench_pair.sh 16777216 2.0

# 没有 Mac：用 CI（同时会跑 Neoverse N2）
gh workflow run bench.yml -f rounds=3
gh run list --workflow bench.yml
gh run download <run-id> -D out      # table.md 即对照表
```
