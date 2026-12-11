#ifndef CRYPTOLIB_MONT_ADX_H
#define CRYPTOLIB_MONT_ADX_H

#include <stdint.h>

/* -m0^{-1} mod 2^64 */
uint64_t cl_mont_n0_u64(uint64_t m0);

/* BMI2+ADX 时可用；否则 cl_mont_mul256 走 C */
int cl_mont_mul256_adx_available(void);
int cl_mont_mul1024_adx_available(void);
int cl_mont_mul2048_adx_available(void);

/* ASM：4×uint64 CIOS + MULX/ADX（仅 x86_64 汇编目标） */
void cl_mont_mul256_adx(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0);

/* ASM：16×uint64 CIOS + MULX/ADX */
void cl_mont_mul1024_adx(uint64_t r[16], const uint64_t a[16],
                         const uint64_t b[16], const uint64_t m[16],
                         uint64_t n0, int almost);
void cl_mont_mul2048_adx(uint64_t r[32], const uint64_t a[32],
                         const uint64_t b[32], const uint64_t m[32],
                         uint64_t n0, int almost);

/* 4×uint64 Montgomery 乘（ADX 优先，否则 C CIOS） */
void cl_mont_mul256_u64(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0);
void cl_mont_mul256_adx(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0);
int cl_mont_mul256_adx_available(void);
void cl_mont_mul4_c(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                    const uint64_t m[4], uint64_t n0);

#if defined(__GNUC__) || defined(__clang__)
static inline void cl_mont_sqr256_u64(uint64_t r[4], const uint64_t a[4],
                                      const uint64_t m[4], uint64_t n0)
{
    if (__builtin_expect(cl_mont_mul256_adx_available(), 1))
        cl_mont_mul256_adx(r, a, a, m, n0);
    else
        cl_mont_mul4_c(r, a, a, m, n0);
}
#else
void cl_mont_sqr256_u64(uint64_t r[4], const uint64_t a[4], const uint64_t m[4],
                        uint64_t n0);
#endif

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

/* 直接 uint64 CIOS；almost=1 仅在无最高溢出肢时保留未约简低 n 肢。
 * 输入须 <R=2^(64*nw)，输出仍 <R，可用于同一模幂链；导出时传 0。 */
void cl_mont_mul_u64(uint64_t *r, const uint64_t *a, const uint64_t *b,
                     const uint64_t *m, int nw, uint64_t n0, int almost);
void cl_mont_sqr_u64(uint64_t *r, const uint64_t *a, const uint64_t *m, int nw,
                     uint64_t n0, int almost);
/* 若 r>=m 则 r-=m（almost 链收尾） */
void cl_mont_red1_u64(uint64_t *r, const uint64_t *m, int nw);

#endif /* CRYPTOLIB_MONT_ADX_H */
