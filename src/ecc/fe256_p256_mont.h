#ifndef CRYPTOLIB_FE256_P256_MONT_H
#define CRYPTOLIB_FE256_P256_MONT_H

/*
 * P-256 专用 Montgomery 乘/平方（Gueron–Krasnov / eprint 2013/816）：
 *   p = 2^256 - 2^224 + 2^192 + 2^96 - 1
 *   n0 = -p^{-1} mod 2^64 = 1
 * 约化无需乘模数：对每个低肢 q，用 q<<32 / q>>32 的加减完成
 * q·p 的等价折叠，最后常数时间条件减 p。
 *
 * 比通用 CIOS 更短；与 OpenSSL ecp_nistz256_mul_mont
 * 同族算法（自研 C，非 asm 移植）。SM2 见 fe256_sm2_mont.h。
 */
#include <stdint.h>

#include "common/ct.h"

#if defined(__GNUC__) || defined(__clang__)

/* p 的 limb1 / limb3（limb0=2^64-1，limb2=0） */
#define FE_P256_POLY1 0x00000000FFFFFFFFULL
#define FE_P256_POLY3 0xFFFFFFFF00000001ULL

/* r = (a+b) mod p，常数时间 csel（与 nistz256_add 同形） */
static inline __attribute__((always_inline)) void
fe_p256_add(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    unsigned __int128 s;
    uint64_t acc0, acc1, acc2, acc3, carry;
    uint64_t d0, d1, d2, d3, br, mask;

    s = (unsigned __int128)a[0] + b[0];
    acc0 = (uint64_t)s;
    carry = (uint64_t)(s >> 64);
    s = (unsigned __int128)a[1] + b[1] + carry;
    acc1 = (uint64_t)s;
    carry = (uint64_t)(s >> 64);
    s = (unsigned __int128)a[2] + b[2] + carry;
    acc2 = (uint64_t)s;
    carry = (uint64_t)(s >> 64);
    s = (unsigned __int128)a[3] + b[3] + carry;
    acc3 = (uint64_t)s;
    carry = (uint64_t)(s >> 64);

    s = (unsigned __int128)acc0 + 1u;
    d0 = (uint64_t)s;
    br = ((uint64_t)(s >> 64)) ? 0u : 1u;
    s = (unsigned __int128)acc1 - FE_P256_POLY1 - br;
    d1 = (uint64_t)s;
    br = (uint64_t)(s >> 64) & 1u;
    s = (unsigned __int128)acc2 - br;
    d2 = (uint64_t)s;
    br = (uint64_t)(s >> 64) & 1u;
    s = (unsigned __int128)acc3 - FE_P256_POLY3 - br;
    d3 = (uint64_t)s;
    br = (uint64_t)(s >> 64) & 1u;
    br = (carry < br) ? 1u : 0u;
    mask = cl_ct_mask(br);
    r[0] = (acc0 & mask) | (d0 & ~mask);
    r[1] = (acc1 & mask) | (d1 & ~mask);
    r[2] = (acc2 & mask) | (d2 & ~mask);
    r[3] = (acc3 & mask) | (d3 & ~mask);
}

/* r = (a-b) mod p */
static inline __attribute__((always_inline)) void
fe_p256_sub(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    unsigned __int128 s;
    uint64_t d0, d1, d2, d3, br;
    uint64_t t0, t1, t2, t3, mask;

    s = (unsigned __int128)a[0] - b[0];
    d0 = (uint64_t)s;
    br = (uint64_t)(s >> 64) & 1u;
    s = (unsigned __int128)a[1] - b[1] - br;
    d1 = (uint64_t)s;
    br = (uint64_t)(s >> 64) & 1u;
    s = (unsigned __int128)a[2] - b[2] - br;
    d2 = (uint64_t)s;
    br = (uint64_t)(s >> 64) & 1u;
    s = (unsigned __int128)a[3] - b[3] - br;
    d3 = (uint64_t)s;
    br = (uint64_t)(s >> 64) & 1u;

    /* tmp = d + p（借位时选用）；p0=2^64-1 */
    s = (unsigned __int128)d0 + 0xFFFFFFFFFFFFFFFFULL;
    t0 = (uint64_t)s;
    {
        uint64_t c = (uint64_t)(s >> 64);
        s = (unsigned __int128)d1 + FE_P256_POLY1 + c;
        t1 = (uint64_t)s;
        c = (uint64_t)(s >> 64);
        s = (unsigned __int128)d2 + c;
        t2 = (uint64_t)s;
        c = (uint64_t)(s >> 64);
        s = (unsigned __int128)d3 + FE_P256_POLY3 + c;
        t3 = (uint64_t)s;
    }
    mask = cl_ct_mask(br); /* borrow → 全 1，选 d+p */
    r[0] = (t0 & mask) | (d0 & ~mask);
    r[1] = (t1 & mask) | (d1 & ~mask);
    r[2] = (t2 & mask) | (d2 & ~mask);
    r[3] = (t3 & mask) | (d3 & ~mask);
}

static inline __attribute__((always_inline)) void
fe_p256_neg(uint64_t r[4], const uint64_t a[4])
{
    static const uint64_t z[4] = {0, 0, 0, 0};

    fe_p256_sub(r, z, a);
}

#if defined(__aarch64__) && defined(CRYPTOLIB_FE256_P256_MONT_ASM)
extern void fe_p256_mul_mont_asm(uint64_t r[4], const uint64_t a[4],
                                 const uint64_t b[4]);
extern void fe_p256_sqr_mont_asm(uint64_t r[4], const uint64_t a[4]);

static inline __attribute__((always_inline)) void
fe_p256_mul_mont(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    fe_p256_mul_mont_asm(r, a, b);
}

static inline __attribute__((always_inline)) void
fe_p256_sqr_mont(uint64_t r[4], const uint64_t a[4])
{
    fe_p256_sqr_mont_asm(r, a);
}
#else

static inline __attribute__((always_inline)) void
fe_p256_mul_mont(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t acc0, acc1, acc2, acc3, acc4, acc5;
    uint64_t t0, t1, t2, t3, bi;
    unsigned __int128 p;
    uint64_t c, br;

    bi = b[0];
    p = (unsigned __int128)a0 * bi;
    acc0 = (uint64_t)p;
    t0 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a1 * bi;
    acc1 = (uint64_t)p;
    t1 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a2 * bi;
    acc2 = (uint64_t)p;
    t2 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a3 * bi;
    acc3 = (uint64_t)p;
    t3 = (uint64_t)(p >> 64);

    p = (unsigned __int128)acc1 + t0;
    acc1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)acc2 + t1 + c;
    acc2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)acc3 + t2 + c;
    acc3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    acc4 = t3 + c;
    acc5 = 0;

    t0 = acc0 << 32;
    t1 = acc0 >> 32;

#define FE_P256_REDUCE_STEP()                                                   \
    do {                                                                       \
        uint64_t _br, _c;                                                      \
        unsigned __int128 _s;                                                  \
        _s = (unsigned __int128)acc0 - t0;                                     \
        t2 = (uint64_t)_s;                                                     \
        _br = (uint64_t)(_s >> 64) & 1u;                                       \
        _s = (unsigned __int128)acc0 - t1 - _br;                               \
        t3 = (uint64_t)_s;                                                     \
        _s = (unsigned __int128)acc1 + t0;                                     \
        acc0 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc2 + t1 + _c;                                \
        acc1 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc3 + t2 + _c;                                \
        acc2 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc4 + t3 + _c;                                \
        acc3 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        acc4 = acc5 + _c;                                                      \
        acc5 = 0;                                                              \
    } while (0)

#define FE_P256_ACCUM_BI()                                                     \
    do {                                                                       \
        uint64_t _lo0, _lo1, _lo2, _lo3, _hi0, _hi1, _hi2, _hi3, _c;           \
        unsigned __int128 _s, _p;                                              \
        _p = (unsigned __int128)a0 * bi;                                       \
        _lo0 = (uint64_t)_p;                                                   \
        _hi0 = (uint64_t)(_p >> 64);                                           \
        _p = (unsigned __int128)a1 * bi;                                       \
        _lo1 = (uint64_t)_p;                                                   \
        _hi1 = (uint64_t)(_p >> 64);                                           \
        _p = (unsigned __int128)a2 * bi;                                       \
        _lo2 = (uint64_t)_p;                                                   \
        _hi2 = (uint64_t)(_p >> 64);                                           \
        _p = (unsigned __int128)a3 * bi;                                       \
        _lo3 = (uint64_t)_p;                                                   \
        _hi3 = (uint64_t)(_p >> 64);                                           \
        _s = (unsigned __int128)acc0 + _lo0;                                   \
        acc0 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc1 + _lo1 + _c;                              \
        acc1 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc2 + _lo2 + _c;                              \
        acc2 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc3 + _lo3 + _c;                              \
        acc3 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc4 + _c;                                     \
        acc4 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc1 + _hi0;                                   \
        acc1 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc2 + _hi1 + _c;                              \
        acc2 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc3 + _hi2 + _c;                              \
        acc3 = (uint64_t)_s;                                                   \
        _c = (uint64_t)(_s >> 64);                                             \
        _s = (unsigned __int128)acc4 + _hi3 + _c;                              \
        acc4 = (uint64_t)_s;                                                   \
        acc5 = (uint64_t)(_s >> 64);                                           \
        t0 = acc0 << 32;                                                       \
        t1 = acc0 >> 32;                                                       \
    } while (0)

    bi = b[1];
    FE_P256_REDUCE_STEP();
    FE_P256_ACCUM_BI();
    bi = b[2];
    FE_P256_REDUCE_STEP();
    FE_P256_ACCUM_BI();
    bi = b[3];
    FE_P256_REDUCE_STEP();
    FE_P256_ACCUM_BI();
    FE_P256_REDUCE_STEP();

#undef FE_P256_REDUCE_STEP
#undef FE_P256_ACCUM_BI

    /* ret - p：adds #1 / sbcs poly；borrow ⇒ 保留原值 */
    {
        unsigned __int128 s;
        uint64_t d0, d1, d2, d3, mask;

        s = (unsigned __int128)acc0 + 1u;
        d0 = (uint64_t)s;
        c = (uint64_t)(s >> 64);
        br = c ? 0u : 1u;
        s = (unsigned __int128)acc1 - FE_P256_POLY1 - br;
        d1 = (uint64_t)s;
        br = (uint64_t)(s >> 64) & 1u;
        s = (unsigned __int128)acc2 - br;
        d2 = (uint64_t)s;
        br = (uint64_t)(s >> 64) & 1u;
        s = (unsigned __int128)acc3 - FE_P256_POLY3 - br;
        d3 = (uint64_t)s;
        br = (uint64_t)(s >> 64) & 1u;
        br = (acc4 < br) ? 1u : 0u; /* acc4 - 0 - br 是否借位 */
        mask = cl_ct_mask(br);    /* borrow→全 1，选原 acc */
        r[0] = (acc0 & mask) | (d0 & ~mask);
        r[1] = (acc1 & mask) | (d1 & ~mask);
        r[2] = (acc2 & mask) | (d2 & ~mask);
        r[3] = (acc3 & mask) | (d3 & ~mask);
    }
}

static inline __attribute__((always_inline)) void
fe_p256_sqr_mont(uint64_t r[4], const uint64_t a[4])
{
    fe_p256_mul_mont(r, a, a);
}

#endif /* aarch64 && CRYPTOLIB_FE256_P256_MONT_ASM */

#endif /* __GNUC__ || __clang__ */

#endif /* CRYPTOLIB_FE256_P256_MONT_H */
