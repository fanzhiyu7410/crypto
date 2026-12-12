/*
 * AVX512-IFMA Montgomery 模乘（radix 2^52），多档定长。
 *
 * 单流：通用 NREG=6 向量 CIOS，覆盖 n52∈{10,20,30,40}；
 * 双流：n52==20 保留寄存器交织优化，其它档两次单流。
 */
#include "bignum/mont_ifma.h"
#include "common/cpu.h"

#include <string.h>

#define IFMA_MASK52 0x000FFFFFFFFFFFFFULL
#define IFMA_T_MAX (CL_IFMA_LIMBS_MAX + 8) /* reduce 暂存 */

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

int cl_mont_ifma_available(void)
{
#if CL_HAVE_IFMA_INTRIN
    return (cl_cpu_features() & CL_CPU_AVX512IFMA) != 0;
#else
    return 0;
#endif
}

int cl_mont_mul1024_ifma_available(void)
{
    return cl_mont_ifma_available();
}

int cl_ifma_n52_for_n64(int n64)
{
    switch (n64) {
    case 8:
        return 10;
    case 16:
        return 20;
    case 24:
        return 30;
    case 32:
        return 40;
    case 48:
        return 60; /* RSA-3072 全模 */
    case 64:
        return 79; /* RSA-4096 全模 */
    default:
        return 0;
    }
}

void cl_ifma_to52_n(uint64_t *r, const uint64_t *a, int n52, int n64)
{
    int i;

    if (r == NULL || a == NULL || n52 <= 0 || n64 <= 0)
        return;
    for (i = 0; i < n52; i++) {
        unsigned bit = (unsigned)(52 * i);
        unsigned li = bit >> 6;
        unsigned off = bit & 63u;
        uint64_t v = 0;

        if ((int)li < n64)
            v = a[li] >> off;
        if (off != 0 && (int)li + 1 < n64)
            v |= a[li + 1] << (64 - off);
        r[i] = v & IFMA_MASK52;
    }
}

void cl_ifma_from52_n(uint64_t *r, const uint64_t *a, int n52, int n64)
{
    int c;

    if (r == NULL || a == NULL || n52 <= 0 || n64 <= 0)
        return;
    for (c = 0; c < n64; c++) {
        unsigned bit = (unsigned)(64 * c);
        unsigned i = bit / 52;
        unsigned off = bit - 52 * i;
        uint64_t v = 0;

        if ((int)i < n52)
            v = a[i] >> off;
        if ((int)i + 1 < n52)
            v |= a[i + 1] << (52 - off);
        if (off > 40 && (int)i + 2 < n52)
            v |= a[i + 2] << (104 - off);
        r[c] = v;
    }
}

static void ifma_reduce52_n(uint64_t *r, const uint64_t *t, const uint64_t *m,
                            int n52)
{
    uint64_t c[IFMA_T_MAX];
    uint64_t carry = 0;
    int i;
    int ge;

    for (i = 0; i < n52 + 2; i++) {
        uint64_t v = t[i] + carry;

        c[i] = v & IFMA_MASK52;
        carry = v >> 52;
    }
    for (; i < n52 + 4 && i < IFMA_T_MAX; i++) {
        c[i] = carry & IFMA_MASK52;
        carry >>= 52;
    }

    ge = (c[n52] != 0) ? 1 : 0;
    if (!ge) {
        ge = 1;
        for (i = n52 - 1; i >= 0; i--) {
            if (c[i] != m[i]) {
                ge = (c[i] > m[i]) ? 1 : 0;
                break;
            }
        }
    }
    if (!ge) {
        memcpy(r, c, sizeof(uint64_t) * (size_t)n52);
        return;
    }
    {
        uint64_t borrow = 0;

        for (i = 0; i < n52; i++) {
            uint64_t mi = m[i] + borrow;

            borrow = (c[i] < mi) ? 1u : 0u;
            r[i] = c[i] - mi;
        }
    }
}

void cl_ifma_mul52_c_n(uint64_t *r, const uint64_t *a, const uint64_t *b,
                       const uint64_t *m, int n52, uint64_t n0_52)
{
    uint64_t t[IFMA_T_MAX];
    int i, j;

    if (r == NULL || a == NULL || b == NULL || m == NULL || n52 <= 0 ||
        n52 > CL_IFMA_LIMBS_MAX)
        return;

    memset(t, 0, sizeof(t));
    for (i = 0; i < n52; i++) {
        uint64_t bi = b[i];
        uint64_t u;
        unsigned __int128 c = 0;

        for (j = 0; j < n52; j++) {
            unsigned __int128 s =
                (unsigned __int128)t[j] + (unsigned __int128)a[j] * bi + c;
            t[j] = (uint64_t)s & IFMA_MASK52;
            c = s >> 52;
        }
        {
            unsigned __int128 s = (unsigned __int128)t[n52] + c;

            t[n52] = (uint64_t)s & IFMA_MASK52;
            t[n52 + 1] = (uint64_t)(s >> 52);
        }

        u = ((t[0] * n0_52) & IFMA_MASK52);
        {
            unsigned __int128 s =
                (unsigned __int128)t[0] + (unsigned __int128)u * m[0];

            c = s >> 52;
        }
        for (j = 1; j < n52; j++) {
            unsigned __int128 s =
                (unsigned __int128)t[j] + (unsigned __int128)u * m[j] + c;

            t[j - 1] = (uint64_t)s & IFMA_MASK52;
            c = s >> 52;
        }
        {
            unsigned __int128 s = (unsigned __int128)t[n52] + c;

            t[n52 - 1] = (uint64_t)s & IFMA_MASK52;
            t[n52] = t[n52 + 1] + (uint64_t)(s >> 52);
            t[n52 + 1] = 0;
        }
    }
    ifma_reduce52_n(r, t, m, n52);
}

#if CL_HAVE_IFMA_INTRIN

CL_IFMA_TGT
static __m512i ifma_load_limbs(const uint64_t *p, int off, int n52)
{
    int rem = n52 - off;

    if (rem >= 8)
        return _mm512_loadu_si512((const void *)(p + off));
    if (rem <= 0)
        return _mm512_setzero_si512();
    return _mm512_maskz_loadu_epi64((__mmask8)((1u << rem) - 1u),
                                    (const void *)(p + off));
}

/* 通用单流：按 n52 选用 ZMM 路数（最多 10×80 槽） */
CL_IFMA_TGT
static void ifma_mul52_vec_n(uint64_t *r, const uint64_t *a, const uint64_t *b,
                             const uint64_t *m, int n52, uint64_t n0_52)
{
    enum { NREG_MAX = 10 };
    const __m512i zero = _mm512_setzero_si512();
    __m512i A[NREG_MAX], Mv[NREG_MAX], T[NREG_MAX];
    uint64_t t[IFMA_T_MAX];
    uint64_t m0 = m[0];
    /* ceil((n52+1)/8)：留一肢进位槽 */
    int nreg = (n52 + 8) / 8;
    int k, i;

    if (nreg < 2)
        nreg = 2;
    if (nreg > NREG_MAX)
        nreg = NREG_MAX;

    for (k = 0; k < nreg; k++) {
        A[k] = ifma_load_limbs(a, k * 8, n52);
        Mv[k] = ifma_load_limbs(m, k * 8, n52);
        T[k] = zero;
    }

    for (i = 0; i < n52; i++) {
        __m512i bv = _mm512_set1_epi64((long long)b[i]);
        __m512i H[NREG_MAX];
        __m512i S[NREG_MAX];
        __m512i uv;
        uint64_t low, u, q;

        for (k = 0; k < nreg; k++) {
            H[k] = _mm512_madd52hi_epu64(zero, A[k], bv);
            T[k] = _mm512_madd52lo_epu64(T[k], A[k], bv);
        }

        low = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(T[0]));
        u = ((low & IFMA_MASK52) * n0_52) & IFMA_MASK52;
        uv = _mm512_set1_epi64((long long)u);

        for (k = 0; k < nreg; k++) {
            T[k] = _mm512_madd52lo_epu64(T[k], Mv[k], uv);
            H[k] = _mm512_madd52hi_epu64(H[k], Mv[k], uv);
        }

        q = (low + ((u * m0) & IFMA_MASK52)) >> 52;

        for (k = 0; k < nreg - 1; k++)
            S[k] = _mm512_alignr_epi64(T[k + 1], T[k], 1);
        S[nreg - 1] = _mm512_alignr_epi64(zero, T[nreg - 1], 1);

        T[0] = _mm512_add_epi64(_mm512_add_epi64(S[0], H[0]),
                                _mm512_maskz_set1_epi64(0x01, (long long)q));
        for (k = 1; k < nreg; k++)
            T[k] = _mm512_add_epi64(S[k], H[k]);
    }

    memset(t, 0, sizeof(uint64_t) * (size_t)(n52 + 2));
    for (k = 0; k < nreg; k++)
        _mm512_storeu_si512((void *)(t + k * 8), T[k]);

    ifma_reduce52_n(r, t, m, n52);
}

/* ---- n52==20 专用双流（保留原吞吐优化）---- */

CL_IFMA_TGT
static void ifma_mul52_vec2_20(uint64_t r1[20], const uint64_t a1[20],
                               const uint64_t b1[20], const uint64_t m1[20],
                               uint64_t n01, uint64_t r2[20],
                               const uint64_t a2[20], const uint64_t b2[20],
                               const uint64_t m2[20], uint64_t n02)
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
    uint64_t t1[24], t2[24];
    const uint64_t mm1 = m1[0];
    const uint64_t mm2 = m2[0];
    const uint64_t a0_p = a1[0];
    const uint64_t a0_q = a2[0];
    __m512i x0 = zero, x1 = zero, x2 = zero;
    __m512i y0 = zero, y1 = zero, y2 = zero;
    __m512i uv1_next, uv2_next;
    int i;

    {
        __m512i bv1 = _mm512_set1_epi64((long long)b1[0]);
        __m512i bv2 = _mm512_set1_epi64((long long)b2[0]);
        __m512i hx0, hx1, hx2, hy0, hy1, hy2;
        uint64_t low1, low2, u1, u2, qq1, qq2;
        __m512i uv1, uv2, s0, s1, s2;

        hx0 = _mm512_madd52hi_epu64(zero, a0, bv1);
        hx1 = _mm512_madd52hi_epu64(zero, a1v, bv1);
        hx2 = _mm512_madd52hi_epu64(zero, a2v, bv1);
        x0 = _mm512_madd52lo_epu64(x0, a0, bv1);
        x1 = _mm512_madd52lo_epu64(x1, a1v, bv1);
        x2 = _mm512_madd52lo_epu64(x2, a2v, bv1);

        hy0 = _mm512_madd52hi_epu64(zero, b0, bv2);
        hy1 = _mm512_madd52hi_epu64(zero, b1v, bv2);
        hy2 = _mm512_madd52hi_epu64(zero, b2v, bv2);
        y0 = _mm512_madd52lo_epu64(y0, b0, bv2);
        y1 = _mm512_madd52lo_epu64(y1, b1v, bv2);
        y2 = _mm512_madd52lo_epu64(y2, b2v, bv2);

        low1 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(x0));
        low2 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(y0));
        u1 = (low1 & IFMA_MASK52) * n01 & IFMA_MASK52;
        u2 = (low2 & IFMA_MASK52) * n02 & IFMA_MASK52;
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

        {
            uint64_t next_T0_p =
                ((uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(x0)) +
                 ((a0_p * b1[1]) & IFMA_MASK52)) &
                IFMA_MASK52;
            uv1_next = _mm512_set1_epi64(
                (long long)(next_T0_p * n01 & IFMA_MASK52));

            uint64_t next_T0_q =
                ((uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(y0)) +
                 ((a0_q * b2[1]) & IFMA_MASK52)) &
                IFMA_MASK52;
            uv2_next = _mm512_set1_epi64(
                (long long)(next_T0_q * n02 & IFMA_MASK52));
        }
    }

    for (i = 1; i < 20; i++) {
        __m512i bv1 = _mm512_set1_epi64((long long)b1[i]);
        __m512i bv2 = _mm512_set1_epi64((long long)b2[i]);
        __m512i hx0, hx1, hx2, hy0, hy1, hy2;
        uint64_t low1, low2, u1, u2, qq1, qq2;
        uint64_t a0b_next_p, a0b_next_q, um0_p, um0_q;
        __m512i s0, s1, s2;

        u1 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(uv1_next));
        u2 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(uv2_next));
        um0_p = (u1 * mm1) & IFMA_MASK52;
        um0_q = (u2 * mm2) & IFMA_MASK52;
        a0b_next_p = (i + 1 < 20) ? (a0_p * b1[i + 1]) & IFMA_MASK52 : 0;
        a0b_next_q = (i + 1 < 20) ? (a0_q * b2[i + 1]) & IFMA_MASK52 : 0;

        hx0 = _mm512_madd52hi_epu64(zero, a0, bv1);
        hx1 = _mm512_madd52hi_epu64(zero, a1v, bv1);
        hx2 = _mm512_madd52hi_epu64(zero, a2v, bv1);
        x0 = _mm512_madd52lo_epu64(x0, a0, bv1);
        x1 = _mm512_madd52lo_epu64(x1, a1v, bv1);
        x2 = _mm512_madd52lo_epu64(x2, a2v, bv1);

        hy0 = _mm512_madd52hi_epu64(zero, b0, bv2);
        hy1 = _mm512_madd52hi_epu64(zero, b1v, bv2);
        hy2 = _mm512_madd52hi_epu64(zero, b2v, bv2);
        y0 = _mm512_madd52lo_epu64(y0, b0, bv2);
        y1 = _mm512_madd52lo_epu64(y1, b1v, bv2);
        y2 = _mm512_madd52lo_epu64(y2, b2v, bv2);

        low1 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(x0));
        low2 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(y0));

        x0 = _mm512_madd52lo_epu64(x0, p0, uv1_next);
        x1 = _mm512_madd52lo_epu64(x1, p1, uv1_next);
        x2 = _mm512_madd52lo_epu64(x2, p2, uv1_next);
        hx0 = _mm512_madd52hi_epu64(hx0, p0, uv1_next);
        hx1 = _mm512_madd52hi_epu64(hx1, p1, uv1_next);
        hx2 = _mm512_madd52hi_epu64(hx2, p2, uv1_next);

        y0 = _mm512_madd52lo_epu64(y0, q0, uv2_next);
        y1 = _mm512_madd52lo_epu64(y1, q1, uv2_next);
        y2 = _mm512_madd52lo_epu64(y2, q2, uv2_next);
        hy0 = _mm512_madd52hi_epu64(hy0, q0, uv2_next);
        hy1 = _mm512_madd52hi_epu64(hy1, q1, uv2_next);
        hy2 = _mm512_madd52hi_epu64(hy2, q2, uv2_next);

        qq1 = (low1 + um0_p) >> 52;
        qq2 = (low2 + um0_q) >> 52;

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

        if (i + 1 < 20) {
            uint64_t next_T0_p =
                (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(x0)) +
                a0b_next_p;
            uv1_next = _mm512_set1_epi64(
                (long long)(next_T0_p * n01 & IFMA_MASK52));

            uint64_t next_T0_q =
                (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(y0)) +
                a0b_next_q;
            uv2_next = _mm512_set1_epi64(
                (long long)(next_T0_q * n02 & IFMA_MASK52));
        }
    }
    _mm512_storeu_si512((void *)t1, x0);
    _mm512_storeu_si512((void *)(t1 + 8), x1);
    _mm512_storeu_si512((void *)(t1 + 16), x2);
    _mm512_storeu_si512((void *)t2, y0);
    _mm512_storeu_si512((void *)(t2 + 8), y1);
    _mm512_storeu_si512((void *)(t2 + 16), y2);

    ifma_reduce52_n(r1, t1, m1, 20);
    ifma_reduce52_n(r2, t2, m2, 20);
}

#endif /* CL_HAVE_IFMA_INTRIN */

void cl_ifma_mul52_n(uint64_t *r, const uint64_t *a, const uint64_t *b,
                     const uint64_t *m, int n52, uint64_t n0_52, int almost)
{
    (void)almost;
    if (r == NULL || a == NULL || b == NULL || m == NULL || n52 <= 0 ||
        n52 > CL_IFMA_LIMBS_MAX)
        return;
#if CL_HAVE_IFMA_INTRIN
    if (cl_mont_ifma_available()) {
        ifma_mul52_vec_n(r, a, b, m, n52, n0_52);
        return;
    }
#endif
    cl_ifma_mul52_c_n(r, a, b, m, n52, n0_52);
}

void cl_ifma_sqr52_n(uint64_t *r, const uint64_t *a, const uint64_t *m,
                     int n52, uint64_t n0_52, int almost)
{
    cl_ifma_mul52_n(r, a, a, m, n52, n0_52, almost);
}

void cl_ifma_mul52x2_n(uint64_t *r1, const uint64_t *a1, const uint64_t *b1,
                       const uint64_t *m1, uint64_t n01, uint64_t *r2,
                       const uint64_t *a2, const uint64_t *b2,
                       const uint64_t *m2, uint64_t n02, int n52)
{
    if (r1 == NULL || r2 == NULL || n52 <= 0 || n52 > CL_IFMA_LIMBS_MAX)
        return;
#if CL_HAVE_IFMA_INTRIN
    if (n52 == 20 && cl_mont_ifma_available()) {
        ifma_mul52_vec2_20(r1, a1, b1, m1, n01, r2, a2, b2, m2, n02);
        return;
    }
#endif
    cl_ifma_mul52_n(r1, a1, b1, m1, n52, n01, 1);
    cl_ifma_mul52_n(r2, a2, b2, m2, n52, n02, 1);
}

void cl_ifma_sqr52x2_n(uint64_t *r1, const uint64_t *a1, const uint64_t *m1,
                       uint64_t n01, uint64_t *r2, const uint64_t *a2,
                       const uint64_t *m2, uint64_t n02, int n52)
{
    cl_ifma_mul52x2_n(r1, a1, a1, m1, n01, r2, a2, a2, m2, n02, n52);
}

/* -------- 旧固定 20 肢 API -------- */

void cl_ifma_to52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[16])
{
    cl_ifma_to52_n(r, a, CL_IFMA_LIMBS, 16);
}

void cl_ifma_from52(uint64_t r[16], const uint64_t a[CL_IFMA_LIMBS])
{
    cl_ifma_from52_n(r, a, CL_IFMA_LIMBS, 16);
}

void cl_ifma_mul52_c(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[CL_IFMA_LIMBS],
                     const uint64_t b[CL_IFMA_LIMBS],
                     const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52)
{
    cl_ifma_mul52_c_n(r, a, b, m, CL_IFMA_LIMBS, n0_52);
}

void cl_ifma_mul52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t b[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52, int almost)
{
    cl_ifma_mul52_n(r, a, b, m, CL_IFMA_LIMBS, n0_52, almost);
}

void cl_ifma_sqr52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52, int almost)
{
    cl_ifma_sqr52_n(r, a, m, CL_IFMA_LIMBS, n0_52, almost);
}

void cl_ifma_mul52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t b1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t b2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02)
{
    cl_ifma_mul52x2_n(r1, a1, b1, m1, n01, r2, a2, b2, m2, n02, CL_IFMA_LIMBS);
}

void cl_ifma_sqr52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02)
{
    cl_ifma_sqr52x2_n(r1, a1, m1, n01, r2, a2, m2, n02, CL_IFMA_LIMBS);
}
