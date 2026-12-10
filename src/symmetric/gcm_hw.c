/*
 * GCM GHASH via PCLMULQDQ。
 * 乘法取自 Intel Carry-Less Multiplication 白皮书；
 * 多块聚合先累加 256-bit 未约化积，再单次 <<1+reduce（GF(2) 线性）。
 */
#include "symmetric/gcm_hw.h"
#include "common/common.h"
#include "common/cpu.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define CL_GCM_CLMUL 1
#include <emmintrin.h>
#include <tmmintrin.h>
#include <wmmintrin.h>
#endif

int cl_gcm_clmul_available(void)
{
#if defined(CL_GCM_CLMUL)
    return (cl_cpu_features() & CL_CPU_PCLMUL) ? 1 : 0;
#else
    return 0;
#endif
}

#if defined(CL_GCM_CLMUL)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static void gcm_clmul_prod(__m128i a, __m128i b, __m128i *lo, __m128i *hi)
{
    __m128i t3, t4, t5, t6;

    t3 = _mm_clmulepi64_si128(a, b, 0x00);
    t6 = _mm_clmulepi64_si128(a, b, 0x11);
    t4 = _mm_clmulepi64_si128(a, b, 0x10);
    t5 = _mm_clmulepi64_si128(a, b, 0x01);
    t4 = _mm_xor_si128(t4, t5);
    t5 = _mm_slli_si128(t4, 8);
    t4 = _mm_srli_si128(t4, 8);
    *lo = _mm_xor_si128(t3, t5);
    *hi = _mm_xor_si128(t6, t4);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static __m128i gcm_clmul_reduce(__m128i t3, __m128i t6)
{
    __m128i t7, t8, t9, t2, t4, t5;

    /* <<1（反射域） */
    t7 = _mm_srli_epi32(t3, 31);
    t8 = _mm_srli_epi32(t6, 31);
    t3 = _mm_slli_epi32(t3, 1);
    t6 = _mm_slli_epi32(t6, 1);
    t9 = _mm_slli_si128(t7, 4);
    t8 = _mm_slli_si128(t8, 4);
    t7 = _mm_srli_si128(t7, 12);
    t8 = _mm_or_si128(t8, t7);
    t3 = _mm_or_si128(t3, t9);
    t6 = _mm_or_si128(t6, t8);

    /* 约化 */
    t7 = _mm_slli_epi32(t3, 31);
    t8 = _mm_slli_epi32(t3, 30);
    t9 = _mm_slli_epi32(t3, 25);
    t7 = _mm_xor_si128(t7, t8);
    t7 = _mm_xor_si128(t7, t9);
    t8 = _mm_srli_si128(t7, 4);
    t7 = _mm_slli_si128(t7, 12);
    t3 = _mm_xor_si128(t3, t7);

    t2 = _mm_srli_epi32(t3, 1);
    t4 = _mm_srli_epi32(t3, 2);
    t5 = _mm_srli_epi32(t3, 7);
    t2 = _mm_xor_si128(t2, t4);
    t2 = _mm_xor_si128(t2, t5);
    t2 = _mm_xor_si128(t2, t8);
    t3 = _mm_xor_si128(t3, t2);
    return _mm_xor_si128(t6, t3);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static __m128i gcm_clmul_gfmul(__m128i a, __m128i b)
{
    __m128i lo, hi;
    gcm_clmul_prod(a, b, &lo, &hi);
    return gcm_clmul_reduce(lo, hi);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static __m128i gcm_load_be_domain(const uint8_t block[16])
{
    const __m128i bswap =
        _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    return _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)block), bswap);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static void gcm_store_domain(__m128i y, uint64_t *y_hi, uint64_t *y_lo)
{
    *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
    *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static __m128i gcm_pow_load(const uint64_t pow_hi[CL_GCM_H_POWERS],
                            const uint64_t pow_lo[CL_GCM_H_POWERS], int idx)
{
    return _mm_set_epi64x((long long)pow_hi[idx], (long long)pow_lo[idx]);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
CL_INLINE void gcm_acc_prod(__m128i *lo, __m128i *hi, __m128i a, __m128i b)
{
    __m128i p0, p1;
    gcm_clmul_prod(a, b, &p0, &p1);
    *lo = _mm_xor_si128(*lo, p0);
    *hi = _mm_xor_si128(*hi, p1);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
void cl_gcm_clmul_mul(uint64_t *y_hi, uint64_t *y_lo, uint64_t h_hi,
                      uint64_t h_lo)
{
    __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
    __m128i h = _mm_set_epi64x((long long)h_hi, (long long)h_lo);
    y = gcm_clmul_gfmul(y, h);
    gcm_store_domain(y, y_hi, y_lo);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
void cl_gcm_clmul_init_powers(uint64_t h_hi, uint64_t h_lo,
                              uint64_t pow_hi[CL_GCM_H_POWERS],
                              uint64_t pow_lo[CL_GCM_H_POWERS])
{
    __m128i h = _mm_set_epi64x((long long)h_hi, (long long)h_lo);
    __m128i cur = h;
    int i;

    for (i = 0; i < CL_GCM_H_POWERS; i++) {
        gcm_store_domain(cur, &pow_hi[i], &pow_lo[i]);
        if (i + 1 < CL_GCM_H_POWERS)
            cur = gcm_clmul_gfmul(cur, h);
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static void gcm_clmul_update4(__m128i *y, const uint64_t pow_hi[CL_GCM_H_POWERS],
                              const uint64_t pow_lo[CL_GCM_H_POWERS],
                              const uint8_t *data)
{
    __m128i x0 = gcm_load_be_domain(data);
    __m128i x1 = gcm_load_be_domain(data + 16);
    __m128i x2 = gcm_load_be_domain(data + 32);
    __m128i x3 = gcm_load_be_domain(data + 48);
    __m128i lo = _mm_setzero_si128();
    __m128i hi = _mm_setzero_si128();

    gcm_acc_prod(&lo, &hi, _mm_xor_si128(*y, x0),
                 gcm_pow_load(pow_hi, pow_lo, 3));
    gcm_acc_prod(&lo, &hi, x1, gcm_pow_load(pow_hi, pow_lo, 2));
    gcm_acc_prod(&lo, &hi, x2, gcm_pow_load(pow_hi, pow_lo, 1));
    gcm_acc_prod(&lo, &hi, x3, gcm_pow_load(pow_hi, pow_lo, 0));
    *y = gcm_clmul_reduce(lo, hi);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static void gcm_clmul_update8(__m128i *y, const uint64_t pow_hi[CL_GCM_H_POWERS],
                              const uint64_t pow_lo[CL_GCM_H_POWERS],
                              const uint8_t *data)
{
    __m128i x0 = gcm_load_be_domain(data);
    __m128i x1 = gcm_load_be_domain(data + 16);
    __m128i x2 = gcm_load_be_domain(data + 32);
    __m128i x3 = gcm_load_be_domain(data + 48);
    __m128i x4 = gcm_load_be_domain(data + 64);
    __m128i x5 = gcm_load_be_domain(data + 80);
    __m128i x6 = gcm_load_be_domain(data + 96);
    __m128i x7 = gcm_load_be_domain(data + 112);
    __m128i lo = _mm_setzero_si128();
    __m128i hi = _mm_setzero_si128();

    gcm_acc_prod(&lo, &hi, _mm_xor_si128(*y, x0),
                 gcm_pow_load(pow_hi, pow_lo, 7));
    gcm_acc_prod(&lo, &hi, x1, gcm_pow_load(pow_hi, pow_lo, 6));
    gcm_acc_prod(&lo, &hi, x2, gcm_pow_load(pow_hi, pow_lo, 5));
    gcm_acc_prod(&lo, &hi, x3, gcm_pow_load(pow_hi, pow_lo, 4));
    gcm_acc_prod(&lo, &hi, x4, gcm_pow_load(pow_hi, pow_lo, 3));
    gcm_acc_prod(&lo, &hi, x5, gcm_pow_load(pow_hi, pow_lo, 2));
    gcm_acc_prod(&lo, &hi, x6, gcm_pow_load(pow_hi, pow_lo, 1));
    gcm_acc_prod(&lo, &hi, x7, gcm_pow_load(pow_hi, pow_lo, 0));
    *y = gcm_clmul_reduce(lo, hi);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
static void gcm_clmul_update16(__m128i *y, const uint64_t pow_hi[CL_GCM_H_POWERS],
                               const uint64_t pow_lo[CL_GCM_H_POWERS],
                               const uint8_t *data)
{
    __m128i lo = _mm_setzero_si128();
    __m128i hi = _mm_setzero_si128();
    int i;

    gcm_acc_prod(&lo, &hi,
                 _mm_xor_si128(*y, gcm_load_be_domain(data)),
                 gcm_pow_load(pow_hi, pow_lo, 15));
    for (i = 1; i < 16; i++)
        gcm_acc_prod(&lo, &hi, gcm_load_be_domain(data + (size_t)i * 16u),
                     gcm_pow_load(pow_hi, pow_lo, 15 - i));
    *y = gcm_clmul_reduce(lo, hi);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,ssse3,sse2")))
#endif
void cl_gcm_clmul_update_blocks(uint64_t *y_hi, uint64_t *y_lo,
                                const uint64_t pow_hi[CL_GCM_H_POWERS],
                                const uint64_t pow_lo[CL_GCM_H_POWERS],
                                const uint8_t *data, size_t nblocks)
{
    __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
    __m128i h = gcm_pow_load(pow_hi, pow_lo, 0);
    size_t i = 0;

    while (i + 16u <= nblocks) {
        gcm_clmul_update16(&y, pow_hi, pow_lo, data + i * 16u);
        i += 16u;
    }
    while (i + 8u <= nblocks) {
        gcm_clmul_update8(&y, pow_hi, pow_lo, data + i * 16u);
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        gcm_clmul_update4(&y, pow_hi, pow_lo, data + i * 16u);
        i += 4u;
    }
    for (; i < nblocks; i++) {
        __m128i x = gcm_load_be_domain(data + i * 16u);
        y = gcm_clmul_gfmul(_mm_xor_si128(y, x), h);
    }
    gcm_store_domain(y, y_hi, y_lo);
}
#else
void cl_gcm_clmul_mul(uint64_t *y_hi, uint64_t *y_lo, uint64_t h_hi,
                      uint64_t h_lo)
{
    (void)y_hi;
    (void)y_lo;
    (void)h_hi;
    (void)h_lo;
}

void cl_gcm_clmul_init_powers(uint64_t h_hi, uint64_t h_lo,
                              uint64_t pow_hi[CL_GCM_H_POWERS],
                              uint64_t pow_lo[CL_GCM_H_POWERS])
{
    int i;

    (void)h_hi;
    (void)h_lo;
    for (i = 0; i < CL_GCM_H_POWERS; i++) {
        pow_hi[i] = 0;
        pow_lo[i] = 0;
    }
}

void cl_gcm_clmul_update_blocks(uint64_t *y_hi, uint64_t *y_lo,
                                const uint64_t pow_hi[CL_GCM_H_POWERS],
                                const uint64_t pow_lo[CL_GCM_H_POWERS],
                                const uint8_t *data, size_t nblocks)
{
    (void)y_hi;
    (void)y_lo;
    (void)pow_hi;
    (void)pow_lo;
    (void)data;
    (void)nblocks;
}
#endif
