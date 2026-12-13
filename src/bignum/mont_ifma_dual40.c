/*
 * RSA-4096 CRT 半模（n52=40）双流 IFMA，独立 TU（避免拖慢 n52=30）。
 * mul：A 与 M 低 32 肢常驻；M 高 8 肢按轮加载（避免 ZMM 溢出）。
 * sqr：复用 mul(a,a)；CIOS 下三角/schoolbook 均未快过交织 mul。
 */
#include "bignum/mont_ifma.h"

#include <string.h>

#define IFMA_MASK52 0x000FFFFFFFFFFFFFULL
#define IFMA_T_MAX (CL_IFMA_LIMBS_MAX + 8)

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define CL_HAVE_IFMA_INTRIN 1
#include <immintrin.h>
#define CL_IFMA_TGT \
    __attribute__((target("avx512f,avx512ifma,avx512dq,avx512vl")))
#else
#define CL_HAVE_IFMA_INTRIN 0
#endif

#if CL_HAVE_IFMA_INTRIN

static int ifma_carry52_n(uint64_t *c, const uint64_t *t, int n52)
{
    uint64_t carry = 0;
    int i;

    for (i = 0; i < n52 + 2; i++) {
        uint64_t v = t[i] + carry;

        c[i] = v & IFMA_MASK52;
        carry = v >> 52;
    }
    for (; i < n52 + 4 && i < IFMA_T_MAX; i++) {
        c[i] = carry & IFMA_MASK52;
        carry >>= 52;
    }
    return (c[n52] != 0 || carry != 0) ? 1 : 0;
}

static void ifma_sub_m52_n(uint64_t *r, const uint64_t *c, const uint64_t *m,
                           int n52)
{
    uint64_t borrow = 0;
    int i;

    for (i = 0; i < n52; i++) {
        uint64_t mi = m[i] + borrow;

        borrow = (c[i] < mi) ? 1u : 0u;
        r[i] = c[i] - mi;
    }
}

static void ifma_reduce52_n(uint64_t *r, const uint64_t *t, const uint64_t *m,
                            int n52, int almost)
{
    uint64_t c[IFMA_T_MAX];
    int hi = ifma_carry52_n(c, t, n52);

    if (almost) {
        if (hi)
            ifma_sub_m52_n(r, c, m, n52);
        else
            memcpy(r, c, sizeof(uint64_t) * (size_t)n52);
        return;
    }
    if (!hi) {
        int ge = 1;
        int i;

        for (i = n52 - 1; i >= 0; i--) {
            if (c[i] != m[i]) {
                ge = (c[i] > m[i]) ? 1 : 0;
                break;
            }
        }
        if (!ge) {
            memcpy(r, c, sizeof(uint64_t) * (size_t)n52);
            return;
        }
    }
    ifma_sub_m52_n(r, c, m, n52);
}

CL_IFMA_TGT
void cl_ifma_mul52x2_40(uint64_t *r1, const uint64_t *a1, const uint64_t *b1,
                        const uint64_t *m1, uint64_t n01, uint64_t *r2,
                        const uint64_t *a2, const uint64_t *b2,
                        const uint64_t *m2, uint64_t n02, int almost)
{
    const __m512i zero = _mm512_setzero_si512();
    const __m512i A10 = _mm512_loadu_si512((const void *)a1);
    const __m512i A11 = _mm512_loadu_si512((const void *)(a1 + 8));
    const __m512i A12 = _mm512_loadu_si512((const void *)(a1 + 16));
    const __m512i A13 = _mm512_loadu_si512((const void *)(a1 + 24));
    const __m512i A14 = _mm512_loadu_si512((const void *)(a1 + 32));
    const __m512i A20 = _mm512_loadu_si512((const void *)a2);
    const __m512i A21 = _mm512_loadu_si512((const void *)(a2 + 8));
    const __m512i A22 = _mm512_loadu_si512((const void *)(a2 + 16));
    const __m512i A23 = _mm512_loadu_si512((const void *)(a2 + 24));
    const __m512i A24 = _mm512_loadu_si512((const void *)(a2 + 32));
    /* 低 32 肢 M 常驻，高 8 肢按轮加载（多驻 2×ZMM，少 2 次/轮读） */
    const __m512i M10c = _mm512_loadu_si512((const void *)m1);
    const __m512i M11c = _mm512_loadu_si512((const void *)(m1 + 8));
    const __m512i M12c = _mm512_loadu_si512((const void *)(m1 + 16));
    const __m512i M13c = _mm512_loadu_si512((const void *)(m1 + 24));
    const __m512i M20c = _mm512_loadu_si512((const void *)m2);
    const __m512i M21c = _mm512_loadu_si512((const void *)(m2 + 8));
    const __m512i M22c = _mm512_loadu_si512((const void *)(m2 + 16));
    const __m512i M23c = _mm512_loadu_si512((const void *)(m2 + 24));
    __m512i T10 = zero, T11 = zero, T12 = zero, T13 = zero, T14 = zero,
            T15 = zero;
    __m512i T20 = zero, T21 = zero, T22 = zero, T23 = zero, T24 = zero,
            T25 = zero;
    __m512i uv1_next = zero, uv2_next = zero;
    uint64_t t1b[48], t2b[48];
    const uint64_t mm1 = m1[0], mm2 = m2[0];
    const uint64_t a0_1 = a1[0], a0_2 = a2[0];
    int i;

    for (i = 0; i < 40; i++) {
        __m512i bv1 = _mm512_set1_epi64((long long)b1[i]);
        __m512i bv2 = _mm512_set1_epi64((long long)b2[i]);
        __m512i H10, H11, H12, H13, H14;
        __m512i H20, H21, H22, H23, H24;
        __m512i M14, M24;
        __m512i S10, S11, S12, S13, S14, S15;
        __m512i S20, S21, S22, S23, S24, S25;
        __m512i uv1, uv2;
        uint64_t low1, low2, u1, u2, q1, q2;
        uint64_t um1 = 0, um2 = 0, a0b1 = 0, a0b2 = 0;

        if (i == 0) {
            H10 = _mm512_madd52hi_epu64(zero, A10, bv1);
            H11 = _mm512_madd52hi_epu64(zero, A11, bv1);
            H12 = _mm512_madd52hi_epu64(zero, A12, bv1);
            H13 = _mm512_madd52hi_epu64(zero, A13, bv1);
            H14 = _mm512_madd52hi_epu64(zero, A14, bv1);
            T10 = _mm512_madd52lo_epu64(T10, A10, bv1);
            T11 = _mm512_madd52lo_epu64(T11, A11, bv1);
            T12 = _mm512_madd52lo_epu64(T12, A12, bv1);
            T13 = _mm512_madd52lo_epu64(T13, A13, bv1);
            T14 = _mm512_madd52lo_epu64(T14, A14, bv1);

            H20 = _mm512_madd52hi_epu64(zero, A20, bv2);
            H21 = _mm512_madd52hi_epu64(zero, A21, bv2);
            H22 = _mm512_madd52hi_epu64(zero, A22, bv2);
            H23 = _mm512_madd52hi_epu64(zero, A23, bv2);
            H24 = _mm512_madd52hi_epu64(zero, A24, bv2);
            T20 = _mm512_madd52lo_epu64(T20, A20, bv2);
            T21 = _mm512_madd52lo_epu64(T21, A21, bv2);
            T22 = _mm512_madd52lo_epu64(T22, A22, bv2);
            T23 = _mm512_madd52lo_epu64(T23, A23, bv2);
            T24 = _mm512_madd52lo_epu64(T24, A24, bv2);

            low1 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(T10));
            low2 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(T20));
            u1 = ((low1 & IFMA_MASK52) * n01) & IFMA_MASK52;
            u2 = ((low2 & IFMA_MASK52) * n02) & IFMA_MASK52;
            uv1 = _mm512_set1_epi64((long long)u1);
            uv2 = _mm512_set1_epi64((long long)u2);
            um1 = (u1 * mm1) & IFMA_MASK52;
            um2 = (u2 * mm2) & IFMA_MASK52;
        } else {
            u1 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(uv1_next));
            u2 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(uv2_next));
            uv1 = uv1_next;
            uv2 = uv2_next;
            um1 = (u1 * mm1) & IFMA_MASK52;
            um2 = (u2 * mm2) & IFMA_MASK52;
            a0b1 = (i + 1 < 40) ? ((a0_1 * b1[i + 1]) & IFMA_MASK52) : 0;
            a0b2 = (i + 1 < 40) ? ((a0_2 * b2[i + 1]) & IFMA_MASK52) : 0;

            H10 = _mm512_madd52hi_epu64(zero, A10, bv1);
            H11 = _mm512_madd52hi_epu64(zero, A11, bv1);
            H12 = _mm512_madd52hi_epu64(zero, A12, bv1);
            H13 = _mm512_madd52hi_epu64(zero, A13, bv1);
            H14 = _mm512_madd52hi_epu64(zero, A14, bv1);
            T10 = _mm512_madd52lo_epu64(T10, A10, bv1);
            T11 = _mm512_madd52lo_epu64(T11, A11, bv1);
            T12 = _mm512_madd52lo_epu64(T12, A12, bv1);
            T13 = _mm512_madd52lo_epu64(T13, A13, bv1);
            T14 = _mm512_madd52lo_epu64(T14, A14, bv1);

            H20 = _mm512_madd52hi_epu64(zero, A20, bv2);
            H21 = _mm512_madd52hi_epu64(zero, A21, bv2);
            H22 = _mm512_madd52hi_epu64(zero, A22, bv2);
            H23 = _mm512_madd52hi_epu64(zero, A23, bv2);
            H24 = _mm512_madd52hi_epu64(zero, A24, bv2);
            T20 = _mm512_madd52lo_epu64(T20, A20, bv2);
            T21 = _mm512_madd52lo_epu64(T21, A21, bv2);
            T22 = _mm512_madd52lo_epu64(T22, A22, bv2);
            T23 = _mm512_madd52lo_epu64(T23, A23, bv2);
            T24 = _mm512_madd52lo_epu64(T24, A24, bv2);

            low1 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(T10));
            low2 = (uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(T20));
        }

        M14 = _mm512_loadu_si512((const void *)(m1 + 32));
        M24 = _mm512_loadu_si512((const void *)(m2 + 32));

        T10 = _mm512_madd52lo_epu64(T10, M10c, uv1);
        T11 = _mm512_madd52lo_epu64(T11, M11c, uv1);
        T12 = _mm512_madd52lo_epu64(T12, M12c, uv1);
        T13 = _mm512_madd52lo_epu64(T13, M13c, uv1);
        T14 = _mm512_madd52lo_epu64(T14, M14, uv1);
        H10 = _mm512_madd52hi_epu64(H10, M10c, uv1);
        H11 = _mm512_madd52hi_epu64(H11, M11c, uv1);
        H12 = _mm512_madd52hi_epu64(H12, M12c, uv1);
        H13 = _mm512_madd52hi_epu64(H13, M13c, uv1);
        H14 = _mm512_madd52hi_epu64(H14, M14, uv1);

        T20 = _mm512_madd52lo_epu64(T20, M20c, uv2);
        T21 = _mm512_madd52lo_epu64(T21, M21c, uv2);
        T22 = _mm512_madd52lo_epu64(T22, M22c, uv2);
        T23 = _mm512_madd52lo_epu64(T23, M23c, uv2);
        T24 = _mm512_madd52lo_epu64(T24, M24, uv2);
        H20 = _mm512_madd52hi_epu64(H20, M20c, uv2);
        H21 = _mm512_madd52hi_epu64(H21, M21c, uv2);
        H22 = _mm512_madd52hi_epu64(H22, M22c, uv2);
        H23 = _mm512_madd52hi_epu64(H23, M23c, uv2);
        H24 = _mm512_madd52hi_epu64(H24, M24, uv2);

        q1 = (low1 + um1) >> 52;
        q2 = (low2 + um2) >> 52;

        S10 = _mm512_alignr_epi64(T11, T10, 1);
        S11 = _mm512_alignr_epi64(T12, T11, 1);
        S12 = _mm512_alignr_epi64(T13, T12, 1);
        S13 = _mm512_alignr_epi64(T14, T13, 1);
        S14 = _mm512_alignr_epi64(T15, T14, 1);
        S15 = _mm512_alignr_epi64(zero, T15, 1);
        S20 = _mm512_alignr_epi64(T21, T20, 1);
        S21 = _mm512_alignr_epi64(T22, T21, 1);
        S22 = _mm512_alignr_epi64(T23, T22, 1);
        S23 = _mm512_alignr_epi64(T24, T23, 1);
        S24 = _mm512_alignr_epi64(T25, T24, 1);
        S25 = _mm512_alignr_epi64(zero, T25, 1);

        T10 = _mm512_add_epi64(_mm512_add_epi64(S10, H10),
                               _mm512_maskz_set1_epi64(0x01, (long long)q1));
        T11 = _mm512_add_epi64(S11, H11);
        T12 = _mm512_add_epi64(S12, H12);
        T13 = _mm512_add_epi64(S13, H13);
        T14 = _mm512_add_epi64(S14, H14);
        T15 = S15;
        T20 = _mm512_add_epi64(_mm512_add_epi64(S20, H20),
                               _mm512_maskz_set1_epi64(0x01, (long long)q2));
        T21 = _mm512_add_epi64(S21, H21);
        T22 = _mm512_add_epi64(S22, H22);
        T23 = _mm512_add_epi64(S23, H23);
        T24 = _mm512_add_epi64(S24, H24);
        T25 = S25;

        if (i + 1 < 40) {
            uint64_t next1 =
                ((uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(T10)) +
                 ((i == 0) ? ((a0_1 * b1[1]) & IFMA_MASK52) : a0b1)) &
                IFMA_MASK52;
            uint64_t next2 =
                ((uint64_t)_mm_cvtsi128_si64(_mm512_castsi512_si128(T20)) +
                 ((i == 0) ? ((a0_2 * b2[1]) & IFMA_MASK52) : a0b2)) &
                IFMA_MASK52;
            uv1_next =
                _mm512_set1_epi64((long long)((next1 * n01) & IFMA_MASK52));
            uv2_next =
                _mm512_set1_epi64((long long)((next2 * n02) & IFMA_MASK52));
        }
    }

    /* T10..T15 已覆盖 reduce 所需 42 肢；无需先 memset */
    _mm512_storeu_si512((void *)t1b, T10);
    _mm512_storeu_si512((void *)(t1b + 8), T11);
    _mm512_storeu_si512((void *)(t1b + 16), T12);
    _mm512_storeu_si512((void *)(t1b + 24), T13);
    _mm512_storeu_si512((void *)(t1b + 32), T14);
    _mm512_storeu_si512((void *)(t1b + 40), T15);
    _mm512_storeu_si512((void *)t2b, T20);
    _mm512_storeu_si512((void *)(t2b + 8), T21);
    _mm512_storeu_si512((void *)(t2b + 16), T22);
    _mm512_storeu_si512((void *)(t2b + 24), T23);
    _mm512_storeu_si512((void *)(t2b + 32), T24);
    _mm512_storeu_si512((void *)(t2b + 40), T25);
    ifma_reduce52_n(r1, t1b, m1, 40, almost);
    ifma_reduce52_n(r2, t2b, m2, 40, almost);
}

CL_IFMA_TGT
void cl_ifma_sqr52x2_40(uint64_t *r1, const uint64_t *a1, const uint64_t *m1,
                        uint64_t n01, uint64_t *r2, const uint64_t *a2,
                        const uint64_t *m2, uint64_t n02, int almost)
{
    cl_ifma_mul52x2_40(r1, a1, a1, m1, n01, r2, a2, a2, m2, n02, almost);
}

CL_IFMA_TGT
void cl_ifma_sqr52x2_40_times(uint64_t *a1, const uint64_t *m1, uint64_t n01,
                              uint64_t *a2, const uint64_t *m2, uint64_t n02,
                              int times, int almost)
{
    int k;

    for (k = 0; k < times; k++) {
        int al = (k + 1 == times) ? almost : 1;

        cl_ifma_mul52x2_40(a1, a1, a1, m1, n01, a2, a2, a2, m2, n02, al);
    }
}

#else

void cl_ifma_mul52x2_40(uint64_t *r1, const uint64_t *a1, const uint64_t *b1,
                        const uint64_t *m1, uint64_t n01, uint64_t *r2,
                        const uint64_t *a2, const uint64_t *b2,
                        const uint64_t *m2, uint64_t n02, int almost)
{
    cl_ifma_mul52_n(r1, a1, b1, m1, 40, n01, almost);
    cl_ifma_mul52_n(r2, a2, b2, m2, 40, n02, almost);
}

void cl_ifma_sqr52x2_40(uint64_t *r1, const uint64_t *a1, const uint64_t *m1,
                        uint64_t n01, uint64_t *r2, const uint64_t *a2,
                        const uint64_t *m2, uint64_t n02, int almost)
{
    cl_ifma_mul52_n(r1, a1, a1, m1, 40, n01, almost);
    cl_ifma_mul52_n(r2, a2, a2, m2, 40, n02, almost);
}

void cl_ifma_sqr52x2_40_times(uint64_t *a1, const uint64_t *m1, uint64_t n01,
                              uint64_t *a2, const uint64_t *m2, uint64_t n02,
                              int times, int almost)
{
    int k;

    for (k = 0; k < times; k++) {
        int al = (k + 1 == times) ? almost : 1;

        cl_ifma_mul52_n(a1, a1, a1, m1, 40, n01, al);
        cl_ifma_mul52_n(a2, a2, a2, m2, 40, n02, al);
    }
}

#endif
