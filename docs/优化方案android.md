# 优化方案（Android / arm64）

目标机：Pixel 3 XL（sdm845，Cortex-A75），指令集只有 AES / PMULL / SHA1 / SHA2。
数字见 [`基准测试android.md`](基准测试android.md)。Apple Silicon 与其他带 SHA512/SHA3 扩展的核见
[`优化方案macOS.md`](优化方案macOS.md)。

> 本文取代 2026-12-14 至 12-17 的旧版方案，旧版可在 git 历史中查看。旧版有几条结论后来被推翻，见第 4 节。

## 1. 瓶颈：A75 是窄核

实测每拍大约只能完成 **1 条 128 位 NEON 运算**，发射宽度 3。由此得出：

- AESE 与 PMULL 抢同一资源，GCM 的 AES 和 GHASH 不能真正并行，优化方向是**减少总指令数**，而不是提高并行度；
- 循环里每一次加载（轮密钥、H 的幂）都直接计入周期，应当常驻寄存器；
- 能用 64 位 NEON 或通用寄存器完成的操作，就不要用 128 位；
- 大小核调度会让数字漂移 10–30%，必须用 `-Pin` 绑定大核测量。

## 2. 已落地

### 2.1 对称与摘要

| 算法 | 文件 | 做法 | 效果（MiB/s） |
| --- | --- | --- | --- |
| AES-GCM | `aes_gcm_arm_kernel.inc` | 窄核加密版 4 块一组，轮密钥与 H 全部常驻寄存器；GHASH 用 Karatsuba，中项拆成 64 位操作；计数器在通用寄存器中递增 | AES-128：1505 → 约 2200 |
| AES-CBC 加密 | `aes_cbc_arm64.S` | 末轮与下一块首轮合并，轮间重叠读写 | 865 → 约 1800 |
| AES-CTR | `aes_arm.c` | 计数器向量化生成，去掉逐块标量进位 | 1394 → 约 3150 |
| SM4 CTR/GCM | `sm4_neon.c` | S 盒 = 仿射 + AESE + 仿射；状态始终留在向量里，不再逐轮搬进搬出通用寄存器 | CTR：52 → 约 170 |
| SHA-256 | `sha256_arm64.S` | SHA2 指令，消息扩展与轮函数交织 | 与 OpenSSL 持平 |
| SHA-512 | `sha512_arm64.S` | Maj 减到 4 条，寄存器轮换代替 `mov` | 约 238 → 270 |
| SM3 | `sm3.c` | 滚动 16 字消息扩展，布尔函数并入加法链 | 与 OpenSSL 持平 |

### 2.2 非对称

| 算法 | 文件 | 做法 |
| --- | --- | --- |
| P-256 | `ecp_nistz256_arm64.S`、`fe256_p256_mont_arm64.S` | 点运算整体用汇编（源自 OpenSSL，Apache-2.0） |
| 秘密标量乘 | `ct_scalar.inc.h`、`ct_select.c` | 常数时间，NEON 扫描整行取表；原理与代价见 [`优化方案windows.md`](优化方案windows.md) 3.4 节。A75 上 P-256 / SM2 慢约 20%，P-384 / P-521 慢约 10% |
| SM2 | `fe256_sm2_mont_arm64.S` | n0=1，约化不含乘法 |
| RSA | `armv8_mont_arm64.S` | sqr8x / mul4x（源自 OpenSSL，Apache-2.0） |
| X25519 | `x25519_fe64.c` | 4×64 位 C 实现（`__int128`），热路径强制内联；2779 → 约 3900–4100 ops/s |
| 曲线模逆 | `modinv64.c` | 常数时间 safegcd |

## 3. 编译隔离

带 `+sha3` 编译时，编译器会把普通的连续异或自动合成 EOR3，在没有该扩展的核上触发 SIGILL，
函数内的运行时判断拦不住。因此 GCM 内核写成模板，由两个编译单元分别包含：
`aes_gcm_arm.c`（基线）与 `aes_gcm_arm_eor3.c`（仅在检测到 SHA3 扩展时调用）。
**不要给 `gcm_hw.c` 或 `aes_gcm_arm.c` 加 `+sha3`。**

## 4. 被推翻或放弃的方案

| 方案 / 旧结论 | 结果 |
| --- | --- |
| “GCM 已到串行上限的 93%，不值得交织” | 推翻。旧上限是按当时的指令数算的，减少指令后上限随之提高 |
| “CBC 已接近延迟下限” | 推翻。首末轮合并后翻倍 |
| P-256/SM2 用 Solinas 约简（C 与汇编） | 慢于 Montgomery，已删除 |
| 模 n 求逆用二进制 EGCD | 已由 safegcd 取代 |
| `mont_arm64.S` 作为默认 | 函数调用与寄存器保存的开销使其慢于内联 C，保持关闭 |
| X25519 域乘汇编（`x25519_fe64_arm64.S`） | 不及内联 C，保持关闭 |

## 5. 剩余工作

| 优先级 | 项目 | 说明 |
| --- | --- | --- |
| 高 | RSA 私钥窗口查表常数时间化 | 与 x86 同一问题，见 [`优化方案windows.md`](优化方案windows.md) 第 5 节 |
| 中 | AES-GCM | 仍落后 OpenSSL。需要继续压指令数：约化次数、尾轮与异或合并、解密路径也改用窄核版 |
| 中 | AES-ECB | 略落后，加宽交织并让轮密钥常驻寄存器 |
| 低 | SHA3-256 | 目前是通用 C 实现，可写标量汇编 |
| 低 | X25519 | 按 A75 的 `umulh` 延迟手工排布阶梯 |

## 6. 验证

```powershell
.\tools\android_build.ps1 -OpenSSL
.\tools\adb_bench.ps1 -TestsOnly
adb shell "cd /data/local/tmp/cryptolib && ./bench_hw 16777216 1.0 -Pin"
adb shell "cd /data/local/tmp/cryptolib && ./bench_openssl 16777216 1.0 -Pin"
```

两个程序交替各跑三轮，用 `tools/bench_table.py` 取中位数出表。
