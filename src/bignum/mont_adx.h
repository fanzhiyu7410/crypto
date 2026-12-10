#ifndef CRYPTOLIB_MONT_ADX_H
#define CRYPTOLIB_MONT_ADX_H

#include <stdint.h>

/* -m0^{-1} mod 2^64 */
uint64_t cl_mont_n0_u64(uint64_t m0);

/* BMI2+ADX 时可用；否则 cl_mont_mul256 走 C */
int cl_mont_mul256_adx_available(void);

/* ASM：4×uint64 CIOS + MULX/ADX（仅 x86_64 汇编目标） */
void cl_mont_mul256_adx(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0);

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

#endif /* CRYPTOLIB_MONT_ADX_H */
