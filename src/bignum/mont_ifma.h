#ifndef CRYPTOLIB_MONT_IFMA_H
#define CRYPTOLIB_MONT_IFMA_H

#include <stdint.h>

/*
 * AVX512-IFMA Montgomery 模乘（radix 2^52），多档定长。
 *
 * 档位：
 *   n64=8  → n52=10  (RSA-1024 CRT)
 *   n64=16 → n52=20  (RSA-2048 CRT / RSA-1024 全模)
 *   n64=24 → n52=30  (RSA-3072 CRT)
 *   n64=32 → n52=40  (RSA-4096 CRT / RSA-2048 全模)
 *   n64=48 → n52=60  (RSA-3072 全模 verify)
 *   n64=64 → n52=79  (RSA-4096 全模 verify)
 *
 * R' = 2^(52*n52)；与 64 位肢 R = 2^(64*n64) 相差
 * extra = 52*n52 - 64*n64  bit，模幂边界用 mod_double 换基。
 */

#define CL_IFMA_LIMBS 20      /* 兼容旧 1024 位 API */
#define CL_IFMA_LIMBS_MAX 80  /* 最大有效 52 肢（含 RSA-4096 全模） */
#define CL_IFMA_N64_MAX 64

/* AVX512F + AVX512IFMA 且 OS 已开启 ZMM */
int cl_mont_ifma_available(void);
/* 旧名 */
int cl_mont_mul1024_ifma_available(void);

/* n64 → n52；不支持返回 0 */
int cl_ifma_n52_for_n64(int n64);

/* n0 = -m^{-1} mod 2^64 → -m^{-1} mod 2^52 */
uint64_t cl_ifma_n0_52(uint64_t n0);

/* n64 个 u64 ↔ n52 个 52 位肢（小端） */
void cl_ifma_to52_n(uint64_t *r, const uint64_t *a, int n52, int n64);
void cl_ifma_from52_n(uint64_t *r, const uint64_t *a, int n52, int n64);

/*
 * r = a·b·R'^{-1} mod m，R' = 2^(52*n52)，结果完全约减。
 * almost 保留兼容：本实现总是完全约减。
 */
void cl_ifma_mul52_n(uint64_t *r, const uint64_t *a, const uint64_t *b,
                     const uint64_t *m, int n52, uint64_t n0_52, int almost);
void cl_ifma_sqr52_n(uint64_t *r, const uint64_t *a, const uint64_t *m,
                     int n52, uint64_t n0_52, int almost);

/* CRT 双流：n52=20/30/40 交织（40 在独立 TU）。almost=1 跳过全量比较约减 */
void cl_ifma_mul52x2_n(uint64_t *r1, const uint64_t *a1, const uint64_t *b1,
                       const uint64_t *m1, uint64_t n01, uint64_t *r2,
                       const uint64_t *a2, const uint64_t *b2,
                       const uint64_t *m2, uint64_t n02, int n52, int almost);
/* n52=40 专用双流（mont_ifma_dual40.c） */
void cl_ifma_mul52x2_40(uint64_t *r1, const uint64_t *a1, const uint64_t *b1,
                        const uint64_t *m1, uint64_t n01, uint64_t *r2,
                        const uint64_t *a2, const uint64_t *b2,
                        const uint64_t *m2, uint64_t n02, int almost);
void cl_ifma_sqr52x2_40(uint64_t *r1, const uint64_t *a1, const uint64_t *m1,
                        uint64_t n01, uint64_t *r2, const uint64_t *a2,
                        const uint64_t *m2, uint64_t n02, int almost);
void cl_ifma_sqr52x2_40_times(uint64_t *a1, const uint64_t *m1, uint64_t n01,
                              uint64_t *a2, const uint64_t *m2, uint64_t n02,
                              int times, int almost);
void cl_ifma_sqr52x2_n(uint64_t *r1, const uint64_t *a1, const uint64_t *m1,
                       uint64_t n01, uint64_t *r2, const uint64_t *a2,
                       const uint64_t *m2, uint64_t n02, int n52, int almost);
void cl_ifma_sqr52x2_n_times(uint64_t *a1, const uint64_t *m1, uint64_t n01,
                             uint64_t *a2, const uint64_t *m2, uint64_t n02,
                             int n52, int times, int almost);

/* 标量 CIOS 参考（差分 / 无 IFMA） */
void cl_ifma_mul52_c_n(uint64_t *r, const uint64_t *a, const uint64_t *b,
                       const uint64_t *m, int n52, uint64_t n0_52);

/* -------- 旧 1024 位固定 API（n52=20, n64=16）-------- */
void cl_ifma_to52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[16]);
void cl_ifma_from52(uint64_t r[16], const uint64_t a[CL_IFMA_LIMBS]);
void cl_ifma_mul52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t b[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52, int almost);
void cl_ifma_sqr52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52, int almost);
void cl_ifma_mul52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t b1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t b2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02);
void cl_ifma_sqr52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02);
void cl_ifma_mul52_c(uint64_t r[CL_IFMA_LIMBS],
                     const uint64_t a[CL_IFMA_LIMBS],
                     const uint64_t b[CL_IFMA_LIMBS],
                     const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52);

#endif /* CRYPTOLIB_MONT_IFMA_H */
