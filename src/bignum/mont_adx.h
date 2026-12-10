#ifndef CRYPTOLIB_MONT_ADX_H
#define CRYPTOLIB_MONT_ADX_H

#include <stdint.h>

/* -m0^{-1} mod 2^64 */
uint64_t cl_mont_n0_u64(uint64_t m0);

/* BMI2+ADX 时可用；否则 cl_mont_mul256 走 C */
int cl_mont_mul256_adx_available(void);
int cl_mont_mul1024_adx_available(void);

/* ASM：4×uint64 CIOS + MULX/ADX（仅 x86_64 汇编目标） */
void cl_mont_mul256_adx(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0);

/* ASM：16×uint64 CIOS + MULX/ADX */
void cl_mont_mul1024_adx(uint64_t r[16], const uint64_t a[16],
                         const uint64_t b[16], const uint64_t m[16],
                         uint64_t n0);

/* 4×uint64 Montgomery 乘（ADX 优先，否则 C CIOS） */
void cl_mont_mul256_u64(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0);
void cl_mont_sqr256_u64(uint64_t r[4], const uint64_t a[4], const uint64_t m[4],
                        uint64_t n0);

/* 8×uint32 小端 ↔ 256-bit Montgomery 乘/方 */
void cl_mont_mul256(uint32_t r[8], const uint32_t a[8], const uint32_t b[8],
                    const uint32_t m[8], uint64_t n0);
void cl_mont_sqr256(uint32_t r[8], const uint32_t a[8], const uint32_t m[8],
                    uint64_t n0);

/* 偶数肢数 uint32 → uint64 CIOS；nw64 = n32/2（支持 16/32 → RSA 半模/全模） */
void cl_mont_mul_u32_via64(uint32_t *r, const uint32_t *a, const uint32_t *b,
                           const uint32_t *m, int n32, uint64_t n0);
/* 同上，但模数已是 uint64 小端（避免每次拆肢） */
void cl_mont_mul_u32_via64_m64(uint32_t *r, const uint32_t *a,
                               const uint32_t *b, const uint64_t *m64, int n32,
                               uint64_t n0);

/* 直接 uint64 CIOS（nw=16/32）；almost=1 时跳过最终条件减（输出 < 2m） */
void cl_mont_mul_u64(uint64_t *r, const uint64_t *a, const uint64_t *b,
                     const uint64_t *m, int nw, uint64_t n0, int almost);
void cl_mont_sqr_u64(uint64_t *r, const uint64_t *a, const uint64_t *m, int nw,
                     uint64_t n0, int almost);
/* 若 r>=m 则 r-=m（almost 链收尾） */
void cl_mont_red1_u64(uint64_t *r, const uint64_t *m, int nw);

#endif /* CRYPTOLIB_MONT_ADX_H */
