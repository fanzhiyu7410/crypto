# Android / arm64 优化方案

基于当前 `build-android-arm64`（Pixel 3 XL / sdm845，API 31，`-march=armv8-a+crypto`）
的实测数据与代码走读，按“收益 / 风险 / 工作量”排序。所有数字单位 MiB/s（摘要、对称）
或 ops/s（非对称），预期值以真机复测为准。

## 1. 瓶颈定位（代码级）

### 1.1 AES-CTR 只跑出 ECB 的 39%（已修复，2.0×）

数据（修复前）：ECB 3536，CTR 1384，GCM 1383。

一次性 CTR 实际走 `stream_ctr_update()`（`src/symmetric/symmetric.c:366`）：AES 已有
融合分支 `aes_ctr_xor_blocks()`，但 **128 位计数器是逐块标量生成**：
`ctr_fill8()` 对每块做一次 16 B `vld1` + 逐字节进位循环（`src/symmetric/aes_arm.c:315`）。
微基准拆分：`ctr-32bit` 3012 MiB/s，`ctr-128bit` 1364 MiB/s（ECB 3524）。

结论：差距来自计数器生成，不是 AES 核；把 128 位计数改成一次 `vrev64` + 向量加
（仅低 64 位溢出时回退逐字节）即可。**已实现，实测 2819 / 2477 / 2201 MiB/s（128/192/256-CTR）。**

### 1.2 GCM：CTR 与 GHASH 完全串行，已接近理论上限

实测（修复后）：CTR32 2985，GHASH 3058，GCM 1517。
`1/(1/2985 + 1/3058) = 1508`，与 1517 吻合 —— 两段在同一条关键路径上，没有重叠。

对 GHASH 做过三种改写并在真机对比：

| 变体 | MiB/s |
| --- | ---: |
| 库内现有 8 块聚合 | **3058** |
| 纯向量乘积（去掉 lane→GPR 往返） | 3043（无差异） |
| 幂预表存向量 | 2657（更慢） |
| Karatsuba 3×pmull | 2640（更慢） |

再试 C 级“CTR(i+1) 与 GHASH(i) 同循环体”的软件流水：**1420 MiB/s**，比串行还差。
Cortex-A75 上 AESE 与 PMULL 争同一组 SIMD 发射端口，没有可重叠的空闲算力。

结论：现实现已到 93% 的串行上限；GCM 要再快只能换 GHASH 归约算法
（4 块 Montgomery 归约可减少移位/异或）或等新核，不是简单调度问题。

### 1.3 SHA-512 汇编只比软实现快 11%

`src/digest/sha512_arm64.S`（`tools/gen_sha512_arm64.py` 生成）：

- 每轮 20+ 条指令，Maj 用 `and/and/and/eor/eor` 5 条；
- 每轮一次 `mov`、一次 W 环栈加载、一次 K 加载；
- 80 轮全展开，但没有做指令级调度（xor 链与 add 链串行）。

237 MiB/s ≈ 11.9 cycle/轮。同架构公开实现约 9~10 cycle/轮，仍有 1.3~1.6× 空间。
另外 SoC 若有 ARMv8.2-SHA512（`sha512h/sha512su`），是 3~4× 量级的另一条路。

### 1.4 CBC 加密受延迟限制

868 MiB/s ≈ 32 cycle/块（10 轮 AESE，每轮 4 cycle 延迟）。理论下界约 40 cycle/块，
当前已经接近，但每块的 load/store、IV 转发、轮密钥重载仍可省。提升空间约 1.2~1.35×。

### 1.5 SM4 NEON 位切片

SM4 本体仍是标量 T 表（`sm4_crypt8()` + 4 张 T 表查表），无 aarch64 专用路径；
CTR/GCM 还要再吃一次 1.1 节的 `xor_bytes` + `secure_zero` 开销。
NEON 位切片（4 块并行 + nibble 表 S 盒 + vaeseq SubBytes 仿射等价）已实现
（见第 8 项），本机实测 CBC ~1.44×、CTR ~0.85×、GCM ~1.08×，未达目标。

### 1.6 非对称

| 项 | 现状 | 热路径 |
| --- | --- | --- |
| P-256 / SM2 | sign 14345 / 11807 | `fe256.c` Solinas 专用域乘 + 平方路径（第 9 项）+ 模 n 求逆常数时间 EGCD（第 17 项）；11392→13664→**14345** / 10029→11856，通用 Montgomery 为回退 |
| P-521 | sign 1086 | `fe521.c` 数组路径，无 9 肢 CIOS |
| X25519 | agree 3737 | C fe64 已开（2779→3737，1.34×）；6000+ 需 aarch64 汇编 |
| Ed25519 | verify 2955 | 同上，fe51 |
| RSA-2048 | sign 285.5，keygen 3.8 | 通用 Montgomery，无 arm64 1024/2048 汇编 |

`src/curve25519/x25519_fe64.c` 的 C fe64 已补完并默认启用（见第 10 项）：
aarch64（`__int128` + `umulh`）实测 2779 → 3737，绕开了 fe51 的进位开销，
但阶梯 9 段串行域运算在 C 下 IPC≈1，距 6000+ 还需汇编级排布。

### 1.7 测量方法

`bench_hw` 没有绑核，sdm845 有 4×A75 + 4×A55，调度到小核或降频会让数字漂移
10~30%。所有优化前后必须同一绑核、同一 governor、同一 `-Bulk/-MinSec` 才可比。
已实现 `-Pin`（POSIX `sched_setaffinity` 绑最后一个最高频核，并打印 CPU 号/频率/governor）与
`-Json`（JSONL 输出）；本文档 P0 项全部完成，所有后续对比均使用 `-Pin` 同一核、3 次中位。

## 2. 分阶段方案

### P0 测量基线（0.5 天，先做）✅ 已全部完成（2026-12-14）

| 事项 | 状态 / 落点 |
| --- | --- |
| bench 绑大核：`sched_setaffinity`（`-Pin` 参数，默认绑最后一个大核） | ✅ `examples/bench_hw.c`、`bench_openssl.c` 均支持；本机 CPU 7（A75 2803 MHz，schedutil） |
| 构建 OpenSSL arm64 静态 `bench_openssl` 并 push（此前只能 soft vs hw 对比） | ✅ `tools/android_openssl.ps1`（3.5.9，no-shared，API 28）+ `android_build.ps1 -OpenSSL` + `adb_bench.ps1` 自动成对跑 |
| 跑分前写 `scaling_governor=performance`（无 root 时至少固定 CPU）| ✅ `adb_bench.ps1` best-effort 写 cpu7；本机生产版不可写 → 自动退化为 `-Pin` 并提示 |
| 输出机器可读 JSON，便于逐次对比 | ✅ `bench_hw -Json` 输出 JSONL（meta/mib/ops），`adb_bench.ps1 -Json` 拉回 `build-android-arm64\bench.json` |

### P1 低风险高收益（进行中）

1. ✅ **AES-CTR 计数器向量化**（已完成）：`ctr_fill8()` 改 `vrev64` + 向量加，
   低 64 位将溢出时回退逐字节；`ctr32_fill8()` 同步用 `vrev32` + `vaddq_u32`。
   实测 AES-128/192/256-CTR **1394/1334/1265 → 2819/2477/2201**（约 2.0×）。
2. ✅ **公开缓冲清零与异或路径**：去掉 CTR 每批 256B 对计数器/密钥流的
   `cl_secure_zero`；`cl_xor_bytes` 增加 aarch64 NEON 分支。
   SM4-CTR ~61 → **52**（neon-aes 位切片实测更低）。
3. ❌ **GHASH 汇编重写**（已否决）：真机对比 4 种实现，库内现有 8 块聚合最快
   （3058），纯向量乘积 3043、向量幂表 2657、Karatsuba 2640。不做。
4. ❌ **CTR+GHASH 融合**（已否决）：C 级软件流水实测 1420 < 串行 1517；
   A75 上 AESE 与 PMULL 争同一组端口，无重叠收益。若换核需重测。
5. ✅ **SHA-512 轮函数重写**（已完成）：Maj 改 4 条（`(a^b)&c ^ a&b`）、
   去掉轮末 `mov`（T1 直接累加进 h 的寄存器，靠寄存器轮转重命名）、
   环形 W 用 `ldp` 一次取 (i-16, i-15)、S0/S1 提前发射。
   实测 238 → **269**（+13%）；软实现 213 未变，仍有 1.26× 优势。
   剩余瓶颈是整数发射带宽（约 2.4 IPC），再快需把消息调度搬到 NEON。
6. **CBC 加密汇编**：链式依赖导致每块约 42 cycle（AESE/AESMC 延迟），
   实测已接近延迟下限，暂不做；若做只是减少 IV 转发，预期 <10%。
7. **构建选项 A/B**：`-O3`、`-fomit-frame-pointer`、`-fno-semantic-interposition`；
   LTO 单独评估（可能放大代码体积，收益不确定）。

### P2 算法级（3~6 天）

8. ✅ **SM4 NEON 位切片**（已完成）：4 块并行（4×u32 装 4 个块），S 盒用 nibble 表 +
   `vqtbl1q_u8` + vaeseq SubBytes 仿射等价（`tools/gen_sm4_affine.py` 生成
   `src/symmetric/sm4_affine.inc`）；CTR/CBC/GCM 共用。实测 neon-aes（CBC ~87/CTR ~52/GCM ~50 MiB/s），
   目标 400~600 未达（本机弱）。
9. ✅ **P-256 / SM2 专用域乘**（已完成）：`src/ecc/fe256_solinas.h` 实现 Solinas 快速约简
   （512 位乘积高 8 个 32 位字按配方展开折叠，`tools/gen_fe256_solinas_unroll.py` 生成并验证）；
   P-256/SM2 的 Fe 改规范表示（z=1 即仿射），`CRYPTOLIB_FE256_NO_SOLINAS` 整体回退纯 Montgomery；
   新增 `fe256_solinas`（P-256/SM2 边界向量）与 `fe256_hwsoft`（硬/软差分签名互验）测试。
   实测（3 次中位）：P-256 sign **11392 → 13498**（1.19×）、verify 7056 → 8870、
   keygen 15725 → 19799；SM2 sign 10029 → **11741**、verify 8683 → 11661、
   KAP 3289 → 4368；ECDH P-256 agree 6383 → 8540。
   平方路径 `fe_solinas_sqr512`（16→10 个 32×32 乘积，约半数平方调用）+ `fe_sqr` 路由
   （`fe_sqr` 调 `fe_solinas_sqr`）；新增 VS/VR_SQR、VS2/VR2_SQR 向量测试
   （软构建中 #if FE256_SOLINAS 排除）。
   含平方路径的 3 次中位：P-256 sign **13664**（0.95× OpenSSL NistZ 14325）、verify 8755、
   keygen 19910；SM2 sign **11856**、verify 11744、KAP 4361；ECDH P-256 agree 8546。
    当时目标 14000~17000 未达（0.95×），后由第 17 项（模 n 求逆 EGCD）达成 14345。
10. ✅ **X25519 / Ed25519 fe64**（X25519 部分已完成）：补完 `x25519_fe64.c` 的 `#if 0` 草案
    —— 修掉阶梯 cswap 掩码 `0-(uint32_t)` 截断 bug（只换低 32 位）、热路径域运算
    `always_inline`；`x25519_fe64_available()` 在 `__SIZEOF_INT128__` 分支返回 1，
    fe51 保留为回退，新增 `x25519.fe64_fe51_diff`（RFC 向量 + 边界 + 64 组随机差分）。
    实测 X25519 2779 → **3737**（3 次中位，1.34×），目标 6000~9000 未达；
    Ed25519 走 fe51 ge 运算不受 fe64 影响，verify 仍 2955（其 5000~7000 目标
    需另行做 Ed25519 专用窗口/fe64 点运算，不在本项）。
11. **P-521 9 肢 CIOS**：`fe521.c` 专用 9×64 模乘，替代数组路径。
    预期 sign 1086 → **1500~1800**。
12. **RSA arm64 模幂**：1024 位半模（16 肢）汇编或 4-bit 窗口 + 无分支条件减，
    RSA-2048 sign 285 → **380~450**；keygen 主要是素数搜索，单独评估。
17. ✅ **模 n 求逆换常数时间 EGCD**（已完成）：`fe256_order_inv` 由 Fermat 链
    （`fe_to_mont → fe_inv → fe_from_mont`，模 n 走通用 Montgomery 5-bit 窗，26.6µs）
    换为固定 512 轮二进制 EGCD（`fe_ct_inv_n`：`fe_half_m`/`fe_sub_m` 掩码选择、无分支、轮数固定）。
    安全上界：记 Q=bitlen(u)+bitlen(v)，每轮 Q 至少减 1，Q₀≤512，收敛于 u==1‖v==1（Q≥2），
    故 512 轮可证覆盖最坏情形；实测随机+边界输入最大收敛 388 轮。
    448 轮再省 2.7µs 但无证明、384 轮实测不收敛，均弃用。
    实测（Pixel 3 XL `-Pin`，3 次中位）：`fe256_order_inv` 27.9 → **24.6µs**，
    P-256 sign 13664 → **14345**、verify 8755 → **9094**——
    **1.00× OpenSSL NistZ sign 14344，目标带 14000~17000 已达**。
    SM2 sign（按密钥缓存 inv(d+1)）/SM2 verify（`bn_mod_inverse`）不经过该路径，持平。
    `CRYPTOLIB_FE256_NO_CT_EGCD` 整体回退原 Fermat 路径；mod p 求逆不换
    （EGCD 23µs > Fermat 15µs，仅阶 n 求逆受益）。
    后续若再压 sign：Solinas `fe_mul`/`fe_sqr` aarch64 汇编（最大杠杆，见第 9 项 mul512 复盘）。

18. **Solinas aarch64 汇编（opt-in，代码完成、性能未达标）**（2026-12-16）
    - 新增 `src/ecc/fe256_solinas_arm64.S`；CMake 选项 `CRYPTOLIB_FE256_SOLINAS_ASM`
      （默认 OFF；ON 时该 `.S` 进入 `CRYPTOLIB_ASM_SOURCES`；aarch64 且该选项 OFF 时
      CMake 自动定义 `CRYPTOLIB_FE256_NO_SOLINAS_ASM`，整体回退 C 实现）。
    - 叶子函数 `fe256_sol_mul_mod_p`（r=x0, a=x1, b=x2, mod=x3, is_sm2=w4）与
      `fe256_sol_sqr_mod_p`（r=x0, a=x1, mod=x2, is_sm2=w3）；`REDUCE` 内联，
      z[0..7] 在 x12..x19，is_sm2 在 w2，mod 指针在 x3。
    - 新的 `MUL512` 宏（4×64 学校书乘，`z[0..7]` → x12..x19）被 mul 与 sqr 共用
      （sqr = a×a）；sqr 叶子 341 → 307 条指令。
    - step-3 带符号进位传播重写（`mov Wd,Wn` + `orr …,lsl #32`，asr/and 折叠，37→18）；
      step-4 保留原 abs + umulh 形式（smulh 链与无符号进位传播不等价，已回退）；
      c0 表保持 `c0 = 2^256 − p`。
    - 验证：NDK clang 汇编 `asm=0`；离线解释器 sim_asm.py 12000 组（mul/sqr × P-256/SM2）0 失败；
      设备单测 96 通过 / 0 失败 / 15 跳过（`fe256_solinas.mul_vectors` 等含 asm 路径）；
      host/soft（选项 OFF）回归通过。
    - 分阶段（设备，3M 迭代）：REDUCE 38.2M ≈ C 38.8M（持平），mulonly 21.9M < C 41.0M，
      full mul 12.6M < C 14.7M，full sqr 12.35M < C 19.2M。
      即 asm 叶子仍慢于内联 C（mul ≈0.85×、sqr ≈0.64×）；mul512 未压到 C 水平，
      后续杠杆：mul512 列累加化 / REDUCE 寄存器占用收窄。
    默认保持 OFF（与第 16 项 mont 汇编同规则）。

### P3 新硬件覆盖

13. **HWCAP 扩充**：`src/common/cpu.c` 增加 `SHA3(17)/SM3(18)/SM4(19)/SHA512(21)`
    与 HWCAP2 的 `SVE2/I8MM/BF16/DOTPROD`，`cpu.h` 增加对应位，
    并 `getauxval(AT_HWCAP/AT_HWCAP2)`，保留 override。
    - 状态（已落地）：`cpu.h` 新增 `CL_CPU_ARM_SHA3/SM3/SM4/SHA512/DOTPROD/SVE2/I8MM/BF16`；
      `cpu.c` 在 Linux/Android 读取 `AT_HWCAP`+`AT_HWCAP2`（含兼容宏定义），保持
      `cl_cpu_features_override()`/soft-forced 语义不变；`bench_hw.c` 输出/JSON 同步暴露新位。
    - 验证：host/soft `ctest --output-on-failure` 通过；Android arm64 构建通过；
      Pixel 3 XL (sdm845, A75 CPU7 -Pin) `cryptolib_tests` 96 通过 / 0 失败 / 15 跳过。
      3 次 `-Bulk 16777216 -MinSec 2 -Pin` 中位：SHA-256 software 139.4 / ARMv8-SHA2 1042.5 MiB/s，
      SHA-512 software 210.0 / arm64-asm 268.9 MiB/s（对照基线 214.8/264.3 MiB/s，无回退；
      设备无 SHA512/SHA3 ISA，仅验证探测/回退）。
14. **SHA-512 ISA 路径**：`vsha512hq_u64` 等内建函数实现 2 块流水，
    在支持 ARMv8.2-SHA512 的机器上 **800~1200**；不支持时保持现有汇编。
    - 状态（已落地，待支持设备实测）：新增 `src/digest/sha512_armv8.c`（`vsha512hq/h2q/su0q/su1q`，
      OpenSSL sha512-armv8 序列；`__attribute__((target("sha3")))` + CMake `-march=armv8.2-a+sha3`）；
      `digest_internal.h`/`sha512_hw.c` 接入，运行时仅在 `CL_CPU_ARM_SHA512` 且非 soft-forced 时进入，
      否则回退 `sha512_arm64.S`（再回退软路径）。
    - 验证：host/soft `ctest --output-on-failure` 通过；Android arm64 构建通过；
      Pixel 3 XL (sdm845, 无 SHA512 ISA) `cryptolib_tests` 96/0/15。
      3 次 `-Bulk 16777216 -MinSec 2 -Pin` 中位：SHA-512 software 213.3 / arm64-asm 265.4 MiB/s
      （对照 P13 210.0/268.9 MiB/s，波动内无回退；ISA 路径因设备不支持未激活，性能待 ARMv8.2-SHA512 设备复测）。
15. **SHA3 ISA 路径**（已落地，待支持设备实测）：新增 `src/digest/sha3_armv8.c`，
    Keccak-f[1600] 24 轮（RC iota）；θ 用 `veor3q`（EOR3），ρ/π 按 b_src/b_rot 表
    用 `vshlq_n_u64`/`vshrq_n_u64` + `vorrq_u64` 生成旋转，χ 用
    `veor/vand` 的等价表达式（b_i ^ (~b_j1 & b_j2)）；`digest_internal.h` 声明
    `cl_keccak_armv8_available`/`cl_keccak_f1600_armv8`；`sha3.c` 的
    `keccak_f1600`/`keccak_fastloop` 在 `CL_CPU_ARM_SHA3` 且非 soft-forced 时优先走
    ISA，否则回退 C/AVX2/soft；CMake 对该文件加 `-march=armv8.2-a+sha3`（与
    sha512_armv8.c 同一组）。
    - 表与 χ 分组公式从 `keccak_f1600_soft`（KECCAK_ROUND 宏）提取，标量转写核对
      （50 组随机状态 × 24 轮）与 soft 完全一致；NDK clang `-march=armv8.2-a+sha3
      -Wall -Wextra` 无警告。
    - 验证：host/soft `ctest --output-on-failure` 通过；Android arm64 构建通过；
       Pixel 3 XL（sdm845，无 SHA3 ISA）`cryptolib_tests` 96/0/15。
    3 次 `-Bulk 16777216 -MinSec 2 -Pin` 中位：SHA-512 software 212.8 / SHA3-256
    software 221.3 MiB/s（对照基线 213.3/219.8 MiB/s，软件路径无回退）；
    ISA 路径因设备不支持未激活，性能待 ARMv8.2-SHA3 设备复测。
16. **`mont_arm64.S` 维持默认关闭**：只有重写为“a/b/m 常驻、无栈溢出”并实测超过
    内联 C 才切换，否则不再投入。

## 3. 目标汇总

| 项目 | 现状 | P1 后 | P2/P3 后 |
| --- | ---: | ---: | ---: |
| AES-128-CTR | 2819 | — | — |
| AES-128-GCM | 1517 | 1517（串行上限 ~1630） | 视归约算法 |
| AES-128-CBC | 865 | 1000~1150 | — |
| SHA-512 | 269 | 269 | 800~1200（新机 ISA） |
| SM4-CTR | 120 | 120 | 400~600（neon-aes 实测 ~52，本机未达） |
| ECDSA P-256 sign | 11410 | — | 14000~17000 ✅（Solinas 13664 + 模 n 求逆 EGCD **14345**，1.00× NistZ 14344） |
| X25519 agree | 2779 | — | 6000~9000（fe64 C 实测 3737，未达） |
| Ed25519 verify | 2955 | — | 5000~7000 |
| ECDSA P-521 sign | 1086 | — | 1500~1800 |
| RSA-2048 sign | 285 | — | 380~450 |

## 4. 每步验证流程

```powershell
# 1. 构建 + 设备单测（-OpenSSL 会交叉构建 OpenSSL 3.5.9 并出 bench_openssl）
.\tools\android_build.ps1 -OpenSSL
.\tools\adb_bench.ps1 -TestsOnly          # 96 passed / 0 failed / 15 skipped 不允许回退

# 2. 绑核 + JSON，各 3 次取中位（同一 -Bulk/-MinSec）
.\tools\adb_bench.ps1 -Bulk 16777216 -MinSec 2 -Pin -Json

# 3. 与优化前、与 OpenSSL 成对比较（bench_openssl 自动与 bench_hw 成对）；更新 docs\基准测试android.md
```

约束：

- 每个优化点单独提交，提交前必须过单测 + 一次前后成对复测；
- 同一设备、同一绑核、同一 governor 才能比较；跨设备数据单独列表；
- 软路径（`cl_cpu_features_override(1, 0)`）结果不得回退；
- 新汇编必须同时提供 C 回退，且 HWCAP 不满足时不进入。

## 5. 风险与回退

| 风险 | 处理 |
| --- | --- |
| GHASH 汇编寄存器分配出错 | 保留 `gcm_hw.c` C 版，`#if` 切回；用现有 GCM 交叉与单测覆盖 |
| NEON 位切片 SM4 侧信道属性变化 | 仅在 bulk 接口启用，单块/CBC 保留 T 表；文档标注 |
| fe64 引入 RFC 7748 不一致 | 先过 `test_ed25519` / X25519 向量与 OpenSSL 交叉，再切默认 |
| 绑核后小核数据缺失 | 输出 CPU 号与频率，保留不绑核对照组 |
| 新 ISA 路径在老设备崩溃 | 全部走 `cl_cpu_features()` 运行时判定，编译期不做假设 |

## 6. 明确不做

- 不重试 GCM “预计算全部 GHASH 块 / 去掉 want 启发式” 的改法（Windows 已实测回退）；
- 不在没有稳定测量手段时改 SHA-512 的自定义 AVX2/pre 变体（Windows 已回退）；
- 不把 `mont_arm64.S` 打开作为默认，除非重写后实测超过内联 C；
- 不为 benchmark 单独加“特判分支”绕过正常 API 路径。
