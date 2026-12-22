#ifndef CRYPTOLIB_FE256_SM2_MONT_H
#define CRYPTOLIB_FE256_SM2_MONT_H

/*
 * SM2 专用 Montgomery 域运算（可移植 C + AArch64 汇编入口）。
 *   p = 2^256 - 2^224 - 2^96 + 2^64 - 1，n0 = -p^{-1} mod 2^64 = 1
 * 商即最低肢 u，(t + u·p)/2^64 等于把下面的 4 肢数加到 limb1..4：
 *   v = { u-(u<<32), -(u>>32), -(u<<32), u-(u>>32) }（同一条借位链，v >= 0）
 * 约化不含乘法；输入输出均 < p，无数据相关分支。
 */
#include <stdint.h>

#include "common/ct.h"

#if defined(__SIZEOF_INT128__)

#define FE_SM2_P1 0xFFFFFFFF00000000ULL
#define FE_SM2_P2 0xFFFFFFFFFFFFFFFFULL
#define FE_SM2_P3 0xFFFFFFFEFFFFFFFFULL

#define FE_SM2_INLINE static inline __attribute__((always_inline))

FE_SM2_INLINE uint64_t fe_sm2_adc(uint64_t a, uint64_t b, uint64_t *c)
{
    unsigned __int128 s = (unsigned __int128)a + b + *c;

    *c = (uint64_t)(s >> 64);
    return (uint64_t)s;
}

FE_SM2_INLINE uint64_t fe_sm2_sbb(uint64_t a, uint64_t b, uint64_t *c)
{
    unsigned __int128 s = (unsigned __int128)a - b - *c;

    *c = (uint64_t)(s >> 64) & 1u;
    return (uint64_t)s;
}

/* r = (top:t) - p（若不借位），否则 t */
FE_SM2_INLINE void fe_sm2_csub(uint64_t r[4], uint64_t t0, uint64_t t1,
                               uint64_t t2, uint64_t t3, uint64_t top)
{
    uint64_t b = 0, d0, d1, d2, d3, mask;

    d0 = fe_sm2_sbb(t0, ~(uint64_t)0, &b);
    d1 = fe_sm2_sbb(t1, FE_SM2_P1, &b);
    d2 = fe_sm2_sbb(t2, FE_SM2_P2, &b);
    d3 = fe_sm2_sbb(t3, FE_SM2_P3, &b);
    (void)fe_sm2_sbb(top, 0, &b);
    mask = cl_ct_mask(b);
    r[0] = (t0 & mask) | (d0 & ~mask);
    r[1] = (t1 & mask) | (d1 & ~mask);
    r[2] = (t2 & mask) | (d2 & ~mask);
    r[3] = (t3 & mask) | (d3 & ~mask);
}

FE_SM2_INLINE void fe_sm2_add(uint64_t r[4], const uint64_t a[4],
                              const uint64_t b[4])
{
    uint64_t c = 0, t0, t1, t2, t3;

    t0 = fe_sm2_adc(a[0], b[0], &c);
    t1 = fe_sm2_adc(a[1], b[1], &c);
    t2 = fe_sm2_adc(a[2], b[2], &c);
    t3 = fe_sm2_adc(a[3], b[3], &c);
    fe_sm2_csub(r, t0, t1, t2, t3, c);
}

FE_SM2_INLINE void fe_sm2_sub(uint64_t r[4], const uint64_t a[4],
                              const uint64_t b[4])
{
    uint64_t c = 0, t0, t1, t2, t3, mask;

    t0 = fe_sm2_sbb(a[0], b[0], &c);
    t1 = fe_sm2_sbb(a[1], b[1], &c);
    t2 = fe_sm2_sbb(a[2], b[2], &c);
    t3 = fe_sm2_sbb(a[3], b[3], &c);
    mask = cl_ct_mask(c);
    c = 0;
    r[0] = fe_sm2_adc(t0, mask, &c);
    r[1] = fe_sm2_adc(t1, FE_SM2_P1 & mask, &c);
    r[2] = fe_sm2_adc(t2, mask, &c);
    r[3] = fe_sm2_adc(t3, FE_SM2_P3 & mask, &c);
}

FE_SM2_INLINE void fe_sm2_mul_c(uint64_t r[4], const uint64_t a[4],
                                const uint64_t b[4])
{
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5;
    int i;

    for (i = 0; i < 4; i++) {
        const uint64_t bi = b[i];
        unsigned __int128 m;
        uint64_t c, L, H, v1, v2, v3, v4;

        /* t += a·bi */
        m = (unsigned __int128)a[0] * bi + t0;
        t0 = (uint64_t)m;
        m = (unsigned __int128)a[1] * bi + t1 + (uint64_t)(m >> 64);
        t1 = (uint64_t)m;
        m = (unsigned __int128)a[2] * bi + t2 + (uint64_t)(m >> 64);
        t2 = (uint64_t)m;
        m = (unsigned __int128)a[3] * bi + t3 + (uint64_t)(m >> 64);
        t3 = (uint64_t)m;
        m = (unsigned __int128)t4 + (uint64_t)(m >> 64);
        t4 = (uint64_t)m;
        t5 = (uint64_t)(m >> 64);

        /* t = (t + t0·p) / 2^64 */
        L = t0 << 32;
        H = t0 >> 32;
        c = 0;
        v1 = fe_sm2_sbb(t0, L, &c);
        v2 = fe_sm2_sbb(0, H, &c);
        v3 = fe_sm2_sbb(0, L, &c);
        v4 = fe_sm2_sbb(t0, H, &c);
        c = 0;
        t0 = fe_sm2_adc(t1, v1, &c);
        t1 = fe_sm2_adc(t2, v2, &c);
        t2 = fe_sm2_adc(t3, v3, &c);
        t3 = fe_sm2_adc(t4, v4, &c);
        t4 = t5 + c;
    }
    fe_sm2_csub(r, t0, t1, t2, t3, t4);
}

#if defined(__aarch64__) && defined(CRYPTOLIB_FE256_P256_MONT_ASM)
extern void fe_sm2_mul_mont_asm(uint64_t r[4], const uint64_t a[4],
                                const uint64_t b[4]);
extern void fe_sm2_sqr_mont_asm(uint64_t r[4], const uint64_t a[4]);
#define fe_sm2_mul(r, a, b) fe_sm2_mul_mont_asm(r, a, b)
#define fe_sm2_sqr(r, a) fe_sm2_sqr_mont_asm(r, a)
#else
#define fe_sm2_mul(r, a, b) fe_sm2_mul_c(r, a, b)
#define fe_sm2_sqr(r, a) fe_sm2_mul_c(r, a, a)
#endif

#endif /* __SIZEOF_INT128__ */

#endif /* CRYPTOLIB_FE256_SM2_MONT_H */
