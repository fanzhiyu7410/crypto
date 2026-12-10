/*
 * GCM GHASH via PCLMULQDQ。
 * 单块乘法取自 Intel Carry-Less Multiplication 白皮书；
 * 多块聚合：Y' = Y·H^n ⊕ X0·H^n ⊕ … ⊕ X_{n-1}·H，减少约化次数。
 */
#include "symmetric/gcm_hw.h"
#include "common/common.h"
#include "common/cpu.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define CL_GCM_CLMUL 1
#include <emmintrin.h>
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
__attribute__((target("pclmul,sse2")))
#endif
static __m128i gcm_clmul_gfmul(__m128i a, __m128i b)
{
    __m128i t3, t4, t5, t6, t7, t8, t9, t2;

    t3 = _mm_clmulepi64_si128(a, b, 0x00);
    t6 = _mm_clmulepi64_si128(a, b, 0x11);
    t4 = _mm_clmulepi64_si128(a, b, 0x10);
    t5 = _mm_clmulepi64_si128(a, b, 0x01);
    t4 = _mm_xor_si128(t4, t5);
    t5 = _mm_slli_si128(t4, 8);
    t4 = _mm_srli_si128(t4, 8);
    t3 = _mm_xor_si128(t3, t5);
    t6 = _mm_xor_si128(t6, t4);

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
    t6 = _mm_xor_si128(t6, t3);
    return t6;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,sse2")))
#endif
static __m128i gcm_load_be_domain(const uint8_t block[16])
{
    uint64_t hi = cl_load_be64(block);
    uint64_t lo = cl_load_be64(block + 8);
    return _mm_set_epi64x((long long)hi, (long long)lo);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,sse2")))
#endif
static void gcm_store_domain(__m128i y, uint64_t *y_hi, uint64_t *y_lo)
{
    *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
    *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,sse2")))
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
__attribute__((target("pclmul,sse2")))
#endif
static void gcm_clmul_update4(__m128i *y, __m128i h, __m128i h2, __m128i h3,
                              __m128i h4, const uint8_t *data)
{
    __m128i x0 = gcm_load_be_domain(data);
    __m128i x1 = gcm_load_be_domain(data + 16);
    __m128i x2 = gcm_load_be_domain(data + 32);
    __m128i x3 = gcm_load_be_domain(data + 48);
    __m128i t;

    /* Y' = (Y⊕X0)·H^4 ⊕ X1·H^3 ⊕ X2·H^2 ⊕ X3·H */
    t = gcm_clmul_gfmul(_mm_xor_si128(*y, x0), h4);
    t = _mm_xor_si128(t, gcm_clmul_gfmul(x1, h3));
    t = _mm_xor_si128(t, gcm_clmul_gfmul(x2, h2));
    t = _mm_xor_si128(t, gcm_clmul_gfmul(x3, h));
    *y = t;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("pclmul,sse2")))
#endif
void cl_gcm_clmul_update_blocks(uint64_t *y_hi, uint64_t *y_lo, uint64_t h_hi,
                                uint64_t h_lo, const uint8_t *data,
                                size_t nblocks)
{
    __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
    __m128i h = _mm_set_epi64x((long long)h_hi, (long long)h_lo);
    __m128i h2 = gcm_clmul_gfmul(h, h);
    __m128i h3 = gcm_clmul_gfmul(h2, h);
    __m128i h4 = gcm_clmul_gfmul(h2, h2);
    size_t i = 0;

    while (i + 4u <= nblocks) {
        gcm_clmul_update4(&y, h, h2, h3, h4, data + i * 16u);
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

void cl_gcm_clmul_update_blocks(uint64_t *y_hi, uint64_t *y_lo, uint64_t h_hi,
                                uint64_t h_lo, const uint8_t *data,
                                size_t nblocks)
{
    (void)y_hi;
    (void)y_lo;
    (void)h_hi;
    (void)h_lo;
    (void)data;
    (void)nblocks;
}
#endif
