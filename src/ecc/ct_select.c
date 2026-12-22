#include "ecc/ct_select.h"

#include "common/cpu.h"
#include "common/ct.h"

#include <string.h>

#if (defined(__x86_64__) || defined(_M_X64)) &&                                \
    (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define CT_SEL_X86 1
#elif defined(__aarch64__)
#include <arm_neon.h>
#define CT_SEL_NEON 1
#endif

#if defined(__GNUC__) || defined(__clang__)
#define CT_SEL_INLINE static inline __attribute__((always_inline))
#else
#define CT_SEL_INLINE static inline
#endif

#if defined(CT_SEL_X86)

#define CT_SEL_AVX2 __attribute__((target("avx2")))

/* always_inline 要求内外 target 一致，所以这里也带 avx2 */
CT_SEL_AVX2 CT_SEL_INLINE void sel_avx2_i(uint8_t *out, const uint8_t *tab,
                                          size_t item, uint32_t n,
                                          uint32_t idx)
{
    const __m256i want = _mm256_set1_epi32((int)idx);
    const __m256i one = _mm256_set1_epi32(1);
    const size_t nv = item / 32;
    __m256i cnt = _mm256_setzero_si256();
    __m256i acc[4];
    __m128i tail = _mm_setzero_si128();
    uint32_t i;
    size_t j;

    for (j = 0; j < nv; j++)
        acc[j] = _mm256_setzero_si256();
    for (i = 0; i < n; i++, tab += item) {
        const __m256i m = _mm256_cmpeq_epi32(cnt, want);

        cnt = _mm256_add_epi32(cnt, one);
        for (j = 0; j < nv; j++)
            acc[j] = _mm256_or_si256(
                acc[j],
                _mm256_and_si256(
                    m, _mm256_loadu_si256((const __m256i *)(tab + 32 * j))));
        if (item % 32 != 0)
            tail = _mm_or_si128(
                tail,
                _mm_and_si128(
                    _mm256_castsi256_si128(m),
                    _mm_loadu_si128((const __m128i *)(tab + 32 * nv))));
    }
    for (j = 0; j < nv; j++)
        _mm256_storeu_si256((__m256i *)(out + 32 * j), acc[j]);
    if (item % 32 != 0)
        _mm_storeu_si128((__m128i *)(out + 32 * nv), tail);
}

CT_SEL_AVX2 static void sel_avx2(uint8_t *out, const uint8_t *tab, size_t item,
                                 uint32_t n, uint32_t idx)
{
    if (item == 64)
        sel_avx2_i(out, tab, 64, n, idx);
    else if (item == 96)
        sel_avx2_i(out, tab, 96, n, idx);
    else
        sel_avx2_i(out, tab, 144, n, idx);
}

CT_SEL_INLINE void sel_base_i(uint8_t *out, const uint8_t *tab, size_t item,
                              uint32_t n, uint32_t idx)
{
    const __m128i want = _mm_set1_epi32((int)idx);
    const __m128i one = _mm_set1_epi32(1);
    const size_t nv = item / 16;
    __m128i cnt = _mm_setzero_si128();
    __m128i acc[9];
    uint32_t i;
    size_t j;

    for (j = 0; j < nv; j++)
        acc[j] = _mm_setzero_si128();
    for (i = 0; i < n; i++, tab += item) {
        const __m128i m = _mm_cmpeq_epi32(cnt, want);

        cnt = _mm_add_epi32(cnt, one);
        for (j = 0; j < nv; j++)
            acc[j] = _mm_or_si128(
                acc[j], _mm_and_si128(m, _mm_loadu_si128((const __m128i *)(
                                             tab + 16 * j))));
    }
    for (j = 0; j < nv; j++)
        _mm_storeu_si128((__m128i *)(out + 16 * j), acc[j]);
}

#elif defined(CT_SEL_NEON)

CT_SEL_INLINE void sel_base_i(uint8_t *out, const uint8_t *tab, size_t item,
                              uint32_t n, uint32_t idx)
{
    const uint32x4_t want = vdupq_n_u32(idx);
    const uint32x4_t one = vdupq_n_u32(1);
    const size_t nv = item / 16;
    uint32x4_t cnt = vdupq_n_u32(0);
    uint8x16_t acc[9];
    uint32_t i;
    size_t j;

    for (j = 0; j < nv; j++)
        acc[j] = vdupq_n_u8(0);
    for (i = 0; i < n; i++, tab += item) {
        const uint8x16_t m = vreinterpretq_u8_u32(vceqq_u32(cnt, want));

        cnt = vaddq_u32(cnt, one);
        for (j = 0; j < nv; j++)
            acc[j] = vorrq_u8(acc[j], vandq_u8(m, vld1q_u8(tab + 16 * j)));
    }
    for (j = 0; j < nv; j++)
        vst1q_u8(out + 16 * j, acc[j]);
}

#else

CT_SEL_INLINE void sel_base_i(uint8_t *out, const uint8_t *tab, size_t item,
                              uint32_t n, uint32_t idx)
{
    const size_t nv = item / 8;
    uint64_t acc[18];
    uint32_t i;
    size_t j;

    memset(acc, 0, sizeof(acc));
    for (i = 0; i < n; i++, tab += item) {
        const uint64_t x = (uint64_t)(i ^ idx);
        const uint64_t m = cl_ct_mask((x - 1u) >> 63); /* x == 0 时全 1 */

        for (j = 0; j < nv; j++) {
            uint64_t v;

            memcpy(&v, tab + 8 * j, 8);
            acc[j] |= v & m;
        }
    }
    memcpy(out, acc, item);
}

#endif

void cl_ct_select(void *out, const void *tab, size_t item, uint32_t n,
                  uint32_t idx)
{
    uint8_t *o = (uint8_t *)out;
    const uint8_t *t = (const uint8_t *)tab;

#if defined(CT_SEL_X86)
    if (cl_cpu_features() & CL_CPU_AVX2) {
        sel_avx2(o, t, item, n, idx);
        return;
    }
#endif
    if (item == 64)
        sel_base_i(o, t, 64, n, idx);
    else if (item == 96)
        sel_base_i(o, t, 96, n, idx);
    else
        sel_base_i(o, t, 144, n, idx);
}
