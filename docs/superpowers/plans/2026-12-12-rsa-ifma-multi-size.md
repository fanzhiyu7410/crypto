# RSA IFMA Multi-Size Implementation Plan

> **For agentic workers:** Execute task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** RSA-1024/2048/3072/4096 CRT 私钥统一走多档定长 AVX512-IFMA，2048 不回退。

**Architecture:** `mont_ifma` 提供按 `n64∈{8,16,24,32}` → `n52∈{10,20,30,40}` 的调度；向量内核按档实例化，2048 保留现有双流；其它档单流 IFMA，CRT 可降级为两次单流。`bignum`/`rsa` 按 `mod_u64_n` 选档。

**Tech Stack:** C11、AVX512-IFMA intrinsics、现有 `Bn`/`Mont`/`rsa` 测试与 `bench_pair.ps1`。

## Global Constraints

- 定长四档，不做运行时任意肢数向量内核
- 无 IFMA 或非常规位宽回退现有路径
- 中文 commit（用户要求时）；本计划内可按任务提交
- 不碰 P-384

---

### Task 1: 多档 IFMA 原语 API + 标量/向量内核

**Files:**
- Modify: `src/bignum/mont_ifma.h`
- Modify: `src/bignum/mont_ifma.c`
- Test: 临时/既有差分（Task 3 接入正式测试）

**Interfaces:**
- Produces:
  - `CL_IFMA_LIMBS_MAX 40`, `cl_ifma_n52_for_n64(int n64)`
  - `cl_mont_ifma_available(void)`（保留 `cl_mont_mul1024_ifma_available` 别名）
  - `cl_ifma_to52_n` / `from52_n` / `mul52_n` / `sqr52_n` / `mul52x2_n`
  - 旧 `CL_IFMA_LIMBS==20` 包装仍可用

- [ ] **Step 1:** 扩展 header：最大肢、档位映射、`_n` API；文档写清 \(R'=2^{52\cdot n52}\) 与 `extra=52*n52-64*n64`。
- [ ] **Step 2:** 实现通用 `to52_n`/`from52_n`/`reduce_n`/`mul52_c_n`。
- [ ] **Step 3:** 宏实例化单流向量 `n52∈{10,20,30,40}`；`20` 可复用/对齐现内核。
- [ ] **Step 4:** `mul52x2_n`：`n52==20` 走现双流；其它两次单流。
- [ ] **Step 5:** 编译 `bench_hw` / 库目标通过。

---

### Task 2: 接入 bignum 模幂与 RSA CRT

**Files:**
- Modify: `src/bignum/bignum.c`（`bn_mod_exp_mont_ifma52`、`bn_mod_exp_mont_crt2`、`bn_mod_exp_mont`）
- Modify: `src/bignum/bignum.h`（crt2 注释）
- Modify: `src/rsa/rsa.c`（CRT 门控）

- [ ] **Step 1:** 将 IFMA 模幂改为按 `mod_u64_n` 选档；换基 `extra`/`2*extra` 次 `mod_double`。
- [ ] **Step 2:** `crt2` 支持 `{8,16,24,32}` 且两路同宽。
- [ ] **Step 3:** `bn_mod_exp_mont`：IFMA 优先；并让 `24` 进入 u64 回退列表。
- [ ] **Step 4:** `rsa.c` 去掉仅 `==16` 限制。

---

### Task 3: 测试

**Files:**
- Modify: `tests/test_rsa.c` 或新增 `tests/test_mont_ifma.c`
- Modify: `tests/CMakeLists.txt`（若新文件）

- [ ] **Step 1:** 每档随机模乘：IFMA on vs 标量 CIOS / `cl_mont_mul_u64`。
- [ ] **Step 2:** RSA-1024/2048/3072/4096 sign+verify；IFMA 强制 off 再对拍。
- [ ] **Step 3:** `ctest` 相关目标全绿。

---

### Task 4: 基准与文档

**Files:**
- Modify: `examples/bench_hw.c` / `bench_openssl.c`（若缺 RSA-4096）
- Modify: `docs/基准测试windows.md`
- Run: `.\tools\bench_pair.ps1`

- [ ] **Step 1:** 成对重测，确认 2048 不回退、3072/4096 数量级改善。
- [ ] **Step 2:** 整表更新 `docs/基准测试windows.md`。

---

## Spec coverage

| Spec 项 | Task |
| --- | --- |
| 四档定长 IFMA | 1 |
| 统一调度 / RSA 门控 | 2 |
| 2048 双流保留 | 1 Step 4 |
| 回退路径 | 2 Step 3 |
| 正确性测试 | 3 |
| 基准文档 | 4 |
