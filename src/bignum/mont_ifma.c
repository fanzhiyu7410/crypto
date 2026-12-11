/*
 * AVX512-IFMA 1024 位 Montgomery 模乘（radix 2^52）。
 *
 * 结构：CIOS，肢体放在 zmm 通道里（24 肢 = 3×zmm，20 有效肢 + 4 填充）。
 * 每轮：
 *   T += a·b_i        （低 52 位 madd52lo 就位累加，高 52 位进 H，移位后再并入）
 *   u  = T[0]·n0 mod 2^52，T += u·m
 *   T >>= 1 肢（valign）+ H + T[0]/2^52 的进位
 * 因为每轮只把 "低 52 位" 与标量进位暴露给串行链，其余 19 肢全程流水。
 */
#include "bignum/mont_ifma.h"
#include "common/cpu.h"

#include <string.h>

#define IFMA_MASK52 0x000FFFFFFFFFFFFFULL
#define IFMA_NL CL_IFMA_LIMBS /* 有效肢数 20 */
#define IFMA_NP 24            /* 容器肢数（3×zmm） */

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define CL_HAVE_IFMA_INTRIN 1
#include <immintrin.h>
#define CL_IFMA_TGT \
    __attribute__((target("avx512f,avx512ifma,avx512dq,avx512vl")))
#else
#define CL_HAVE_IFMA_INTRIN 0
#endif

uint64_t cl_ifma_n0_52(uint64_t n0)
{
    return n0 & IFMA_MASK52;
}

int cl_mont_mul1024_ifma_available(void)
{
#if CL_HAVE_IFMA_INTRIN
    return (cl_cpu_features() & CL_CPU_AVX512IFMA) != 0;
#else
    return 0;
#endif
}

/* ------------------------------------------------------------------------- */
/* 1024 位 ↔ 20×52 位肢                                                       */
/* ------------------------------------------------------------------------- */

void cl_ifma_to52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[16])
{
    int i;

    for (i = 0; i < CL_IFMA_LIMBS; i++) {
        unsigned bit = (unsigned)(52 * i);
        unsigned li = bit >> 6;
        unsigned off = bit & 63u;
        uint64_t v = 0;

        if (li < 16)
            v = a[li] >> off;
        if (off != 0 && li + 1 < 16)
            v |= a[li + 1] << (64 - off);
        r[i] = v & IFMA_MASK52;
    }
}

void cl_ifma_from52(uint64_t r[16], const uint64_t a[CL_IFMA_LIMBS])
{
    int c;

    for (c = 0; c < 16; c++) {
        unsigned bit = (unsigned)(64 * c);
        unsigned i = bit / 52;
        unsigned off = bit - 52 * i;
        uint64_t v = 0;

        if (i < CL_IFMA_LIMBS)
            v = a[i] >> off;
        if (i + 1 < CL_IFMA_LIMBS)
            v |= a[i + 1] << (52 - off);
        /* 64 > 52：off>40 时窗口还会跨到第三肢 */
        if (off > 40 && i + 2 < CL_IFMA_LIMBS)
            v |= a[i + 2] << (104 - off);
        r[c] = v;
    }
}

/* ------------------------------------------------------------------------- */
/* 收尾：脏肢归一 + 单次条件减                                                */
/* ------------------------------------------------------------------------- */

static void ifma_reduce52(uint64_t r[CL_IFMA_LIMBS],
                          const uint64_t t[IFMA_NP],
                          const uint64_t m[CL_IFMA_LIMBS])
{
    uint64_t c[IFMA_NP];
    uint64_t carry = 0;
    int i;
    int ge;

    for (i = 0; i < IFMA_NP; i++) {
        uint64_t v = t[i] + carry;

        c[i] = v & IFMA_MASK52;
        carry = v >> 52;
    }
    /* 值 < 2m < 2^1025：c[20] 只能是 0/1，c[21..23] 恒为 0 */

    ge = (c[CL_IFMA_LIMBS] != 0) ? 1 : 0;
    if (!ge) {
        ge = 1;
        for (i = CL_IFMA_LIMBS - 1; i >= 0; i--) {
            if (c[i] != m[i]) {
                ge = (c[i] > m[i]) ? 1 : 0;
                break;
            }
        }
    }
    if (!ge) {
        memcpy(r, c, sizeof(uint64_t) * (size_t)CL_IFMA_LIMBS);
        return;
    }
    {
        uint64_t borrow = 0;

        for (i = 0; i < CL_IFMA_LIMBS; i++) {
            uint64_t mi = m[i] + borrow;

            borrow = (c[i] < mi) ? 1u : 0u;
            r[i] = c[i] - mi;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* 标量参考：__int128 CIOS（同时作为无 IFMA 平台的实现）                       */
/* ------------------------------------------------------------------------- */

void cl_ifma_mul52_c(uint64_t r[CL_IFMA_LIMBS],
                     const uint64_t a[CL_IFMA_LIMBS],
                     const uint64_t b[CL_IFMA_LIMBS],
                     const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52)
{
    uint64_t t[IFMA_NP];
    int i, j;

    memset(t, 0, sizeof(t));
    for (i = 0; i < IFMA_NL; i++) {
        uint64_t bi = b[i];
        uint64_t u;
        unsigned __int128 c = 0;

        for (j = 0; j < IFMA_NL; j++) {
            unsigned __int128 s =
                (unsigned __int128)t[j] + (unsigned __int128)a[j] * bi + c;
            t[j] = (uint64_t)s & IFMA_MASK52;
            c = s >> 52;
        }
        {
            unsigned __int128 s = (unsigned __int128)t[IFMA_NL] + c;

            t[IFMA_NL] = (uint64_t)s & IFMA_MASK52;
            t[IFMA_NL + 1] = (uint64_t)(s >> 52);
        }

        u = ((t[0] * n0_52) & IFMA_MASK52);
        {
            unsigned __int128 s =
                (unsigned __int128)t[0] + (unsigned __int128)u * m[0];

            c = s >> 52; /* 低 52 位为 0，随移位丢弃 */
        }
        for (j = 1; j < IFMA_NL; j++) {
            unsigned __int128 s =
                (unsigned __int128)t[j] + (unsigned __int128)u * m[j] + c;

            t[j - 1] = (uint64_t)s & IFMA_MASK52;
            c = s >> 52;
        }
        {
            unsigned __int128 s = (unsigned __int128)t[IFMA_NL] + c;

            t[IFMA_NL - 1] = (uint64_t)s & IFMA_MASK52;
            t[IFMA_NL] = t[IFMA_NL + 1] + (uint64_t)(s >> 52);
            t[IFMA_NL + 1] = 0;
        }
    }
    ifma_reduce52(r, t, m);
}

/* ------------------------------------------------------------------------- */
/* AVX512-IFMA 内核                                                          */
/* ------------------------------------------------------------------------- */

#if CL_HAVE_IFMA_INTRIN

CL_IFMA_TGT
static void ifma_mul52_vec(uint64_t r[CL_IFMA_LIMBS],
                           const uint64_t a[CL_IFMA_LIMBS],
                           const uint64_t b[CL_IFMA_LIMBS],
                           const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52)
{
    const __m512i zero = _mm512_setzero_si512();
    const __m512i a0 = _mm512_loadu_si512((const void *)a);
    const __m512i a1 = _mm512_loadu_si512((const void *)(a + 8));
    const __m512i a2 = _mm512_maskz_loadu_epi64(0x0F, (const void *)(a + 16));
    const __m512i m0v = _mm512_loadu_si512((const void *)m);
    const __m512i m1v = _mm512_loadu_si512((const void *)(m + 8));
    const __m512i m2v = _mm512_maskz_loadu_epi64(0x0F, (const void *)(m + 16));
    uint64_t t[IFMA_NP];
    uint64_t m0 = m[0];
    __m512i t0 = zero;
    __m512i t1 = zero;
    __m512i t2 = zero;
    int i;

    for (i = 0; i < IFMA_NL; i++) {
        __m512i bv = _mm512_set1_epi64((long long)b[i]);
        __m512i h0 = zero;
        __m512i h1 = zero;
        __m512i h2 = zero;
        uint64_t low;
        uint64_t u;
        uint64_t q;
        __m512i uv;
        __m512i s0, s1, s2;

        t0 = _mm512_madd52lo_epu64(t0, a0, bv);
        t1 = _mm512_madd52lo_epu64(t1, a1, bv);
        t2 = _mm512_madd52lo_epu64(t2, a2, bv);
        h0 = _mm512_madd52hi_epu64(h0, a0, bv);
        h1 = _mm512_madd52hi_epu64(h1, a1, bv);
        h2 = _mm512_madd52hi_epu64(h2, a2, bv);

        low = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(t0));
        u = ((low & IFMA_MASK52) * n0_52) & IFMA_MASK52;
        uv = _mm512_set1_epi64((long long)u);

        t0 = _mm512_madd52lo_epu64(t0, m0v, uv);
        t1 = _mm512_madd52lo_epu64(t1, m1v, uv);
        t2 = _mm512_madd52lo_epu64(t2, m2v, uv);
        h0 = _mm512_madd52hi_epu64(h0, m0v, uv);
        h1 = _mm512_madd52hi_epu64(h1, m1v, uv);
        h2 = _mm512_madd52hi_epu64(h2, m2v, uv);

        q = (low + ((u * m0) & IFMA_MASK52)) >> 52;

        s0 = _mm512_alignr_epi64(t1, t0, 1);
        s1 = _mm512_alignr_epi64(t2, t1, 1);
        s2 = _mm512_alignr_epi64(zero, t2, 1);
        t0 = _mm512_add_epi64(_mm512_add_epi64(s0, h0),
                              _mm512_maskz_set1_epi64(0x01, (long long)q));
        t1 = _mm512_add_epi64(s1, h1);
        t2 = _mm512_add_epi64(s2, h2);
    }
    _mm512_storeu_si512((void *)t, t0);
    _mm512_storeu_si512((void *)(t + 8), t1);
    _mm512_storeu_si512((void *)(t + 16), t2);

    ifma_reduce52(r, t, m);
}

#endif /* CL_HAVE_IFMA_INTRIN */

void cl_ifma_mul52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t b[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52, int almost)
{
    (void)almost;
#if CL_HAVE_IFMA_INTRIN
    if (cl_mont_mul1024_ifma_available()) {
        ifma_mul52_vec(r, a, b, m, n0_52);
        return;
    }
#endif
    cl_ifma_mul52_c(r, a, b, m, n0_52);
}

void cl_ifma_sqr52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52, int almost)
{
    cl_ifma_mul52(r, a, a, m, n0_52, almost);
}

/* ------------------------------------------------------------------------- */
/* 双流内核：两条独立模乘交织，摊掉每轮的串行链                                 */
/* ------------------------------------------------------------------------- */

#if CL_HAVE_IFMA_INTRIN

CL_IFMA_TGT
static void ifma_mul52_vec2(uint64_t r1[CL_IFMA_LIMBS],
                            const uint64_t a1[CL_IFMA_LIMBS],
                            const uint64_t b1[CL_IFMA_LIMBS],
                            const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                            uint64_t r2[CL_IFMA_LIMBS],
                            const uint64_t a2[CL_IFMA_LIMBS],
                            const uint64_t b2[CL_IFMA_LIMBS],
                            const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02)
{
    const __m512i zero = _mm512_setzero_si512();
    const __m512i a0 = _mm512_loadu_si512((const void *)a1);
    const __m512i a1v = _mm512_loadu_si512((const void *)(a1 + 8));
    const __m512i a2v = _mm512_maskz_loadu_epi64(0x0F, (const void *)(a1 + 16));
    const __m512i b0 = _mm512_loadu_si512((const void *)a2);
    const __m512i b1v = _mm512_loadu_si512((const void *)(a2 + 8));
    const __m512i b2v = _mm512_maskz_loadu_epi64(0x0F, (const void *)(a2 + 16));
    const __m512i p0 = _mm512_loadu_si512((const void *)m1);
    const __m512i p1 = _mm512_loadu_si512((const void *)(m1 + 8));
    const __m512i p2 = _mm512_maskz_loadu_epi64(0x0F, (const void *)(m1 + 16));
    const __m512i q0 = _mm512_loadu_si512((const void *)m2);
    const __m512i q1 = _mm512_loadu_si512((const void *)(m2 + 8));
    const __m512i q2 = _mm512_maskz_loadu_epi64(0x0F, (const void *)(m2 + 16));
    uint64_t t1[IFMA_NP];
    uint64_t t2[IFMA_NP];
    uint64_t mm1 = m1[0];
    uint64_t mm2 = m2[0];
    __m512i x0 = zero, x1 = zero, x2 = zero;
    __m512i y0 = zero, y1 = zero, y2 = zero;
    int i;

    for (i = 0; i < IFMA_NL; i++) {
        __m512i bv1 = _mm512_set1_epi64((long long)b1[i]);
        __m512i bv2 = _mm512_set1_epi64((long long)b2[i]);
        __m512i hx0 = zero, hx1 = zero, hx2 = zero;
        __m512i hy0 = zero, hy1 = zero, hy2 = zero;
        uint64_t low1, low2, u1, u2, qq1, qq2;
        __m512i uv1, uv2, s0, s1, s2;

        x0 = _mm512_madd52lo_epu64(x0, a0, bv1);
        x1 = _mm512_madd52lo_epu64(x1, a1v, bv1);
        x2 = _mm512_madd52lo_epu64(x2, a2v, bv1);
        hx0 = _mm512_madd52hi_epu64(hx0, a0, bv1);
        hx1 = _mm512_madd52hi_epu64(hx1, a1v, bv1);
        hx2 = _mm512_madd52hi_epu64(hx2, a2v, bv1);

        y0 = _mm512_madd52lo_epu64(y0, b0, bv2);
        y1 = _mm512_madd52lo_epu64(y1, b1v, bv2);
        y2 = _mm512_madd52lo_epu64(y2, b2v, bv2);
        hy0 = _mm512_madd52hi_epu64(hy0, b0, bv2);
        hy1 = _mm512_madd52hi_epu64(hy1, b1v, bv2);
        hy2 = _mm512_madd52hi_epu64(hy2, b2v, bv2);

        low1 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(x0));
        low2 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(y0));
        u1 = ((low1 & IFMA_MASK52) * n01) & IFMA_MASK52;
        u2 = ((low2 & IFMA_MASK52) * n02) & IFMA_MASK52;
        uv1 = _mm512_set1_epi64((long long)u1);
        uv2 = _mm512_set1_epi64((long long)u2);

        x0 = _mm512_madd52lo_epu64(x0, p0, uv1);
        x1 = _mm512_madd52lo_epu64(x1, p1, uv1);
        x2 = _mm512_madd52lo_epu64(x2, p2, uv1);
        hx0 = _mm512_madd52hi_epu64(hx0, p0, uv1);
        hx1 = _mm512_madd52hi_epu64(hx1, p1, uv1);
        hx2 = _mm512_madd52hi_epu64(hx2, p2, uv1);

        y0 = _mm512_madd52lo_epu64(y0, q0, uv2);
        y1 = _mm512_madd52lo_epu64(y1, q1, uv2);
        y2 = _mm512_madd52lo_epu64(y2, q2, uv2);
        hy0 = _mm512_madd52hi_epu64(hy0, q0, uv2);
        hy1 = _mm512_madd52hi_epu64(hy1, q1, uv2);
        hy2 = _mm512_madd52hi_epu64(hy2, q2, uv2);

        qq1 = (low1 + ((u1 * mm1) & IFMA_MASK52)) >> 52;
        qq2 = (low2 + ((u2 * mm2) & IFMA_MASK52)) >> 52;

        s0 = _mm512_alignr_epi64(x1, x0, 1);
        s1 = _mm512_alignr_epi64(x2, x1, 1);
        s2 = _mm512_alignr_epi64(zero, x2, 1);
        x0 = _mm512_add_epi64(_mm512_add_epi64(s0, hx0),
                              _mm512_maskz_set1_epi64(0x01, (long long)qq1));
        x1 = _mm512_add_epi64(s1, hx1);
        x2 = _mm512_add_epi64(s2, hx2);

        s0 = _mm512_alignr_epi64(y1, y0, 1);
        s1 = _mm512_alignr_epi64(y2, y1, 1);
        s2 = _mm512_alignr_epi64(zero, y2, 1);
        y0 = _mm512_add_epi64(_mm512_add_epi64(s0, hy0),
                              _mm512_maskz_set1_epi64(0x01, (long long)qq2));
        y1 = _mm512_add_epi64(s1, hy1);
        y2 = _mm512_add_epi64(s2, hy2);
    }
    _mm512_storeu_si512((void *)t1, x0);
    _mm512_storeu_si512((void *)(t1 + 8), x1);
    _mm512_storeu_si512((void *)(t1 + 16), x2);
    _mm512_storeu_si512((void *)t2, y0);
    _mm512_storeu_si512((void *)(t2 + 8), y1);
    _mm512_storeu_si512((void *)(t2 + 16), y2);

    ifma_reduce52(r1, t1, m1);
    ifma_reduce52(r2, t2, m2);
}

#endif /* CL_HAVE_IFMA_INTRIN */

void cl_ifma_mul52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t b1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t b2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02)
{
#if CL_HAVE_IFMA_INTRIN
    if (cl_mont_mul1024_ifma_available()) {
        ifma_mul52_vec2(r1, a1, b1, m1, n01, r2, a2, b2, m2, n02);
        return;
    }
#endif
    cl_ifma_mul52_c(r1, a1, b1, m1, n01);
    cl_ifma_mul52_c(r2, a2, b2, m2, n02);
}

void cl_ifma_sqr52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02)
{
    cl_ifma_mul52x2(r1, a1, a1, m1, n01, r2, a2, a2, m2, n02);
}
