#include "bignum/ct_table.h"

#include "common/cpu.h"
#include "common/ct.h"

#if (defined(__x86_64__) || defined(_M_X64)) &&                                \
    (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define CT_TAB_X86 1
#elif defined(__aarch64__)
#include <arm_neon.h>
#define CT_TAB_NEON 1
#endif

/* 从第 from 个字起逐字扫描：向量版的尾部，也是无 SIMD 时的完整实现 */
static void table_get_words(uint64_t *out, const uint64_t *tab, int stride,
                            int from, int words, int n, uint64_t idx)
{
    int i, j;

    for (j = from; j < words; j++) {
        const uint64_t *p = tab + j;
        uint64_t acc = 0;

        for (i = 0; i < n; i++, p += stride)
            acc |= *p & cl_ct_mask((((uint64_t)i ^ idx) - 1u) >> 63);
        out[j] = acc;
    }
}

#if defined(CT_TAB_X86)

#define CT_TAB_512 __attribute__((target("avx512f,avx512dq")))
#define CT_TAB_256 __attribute__((target("avx2")))

/*
 * 一次取 nv 个向量。nv 是编译期常量，行号与 idx 在寄存器里比较得到掩码，
 * 每个向量一条带内存操作数的 vpternlogq（0xF8：acc | (row & idx)）。
 */
CT_TAB_512 static inline __attribute__((always_inline)) void
block_avx512(uint64_t *out, const uint64_t *p, int stride, int nv, int n,
             uint64_t idx)
{
    const __m512i want = _mm512_set1_epi64((long long)idx);
    const __m512i one = _mm512_set1_epi64(1);
    __m512i cnt = _mm512_setzero_si512();
    __m512i acc[5];
    int i, k;

    for (k = 0; k < nv; k++)
        acc[k] = _mm512_setzero_si512();
    for (i = 0; i < n; i++, p += stride) {
        const __m512i m =
            _mm512_movm_epi64(_mm512_cmpeq_epi64_mask(cnt, want));

        cnt = _mm512_add_epi64(cnt, one);
        for (k = 0; k < nv; k++)
            acc[k] = _mm512_ternarylogic_epi64(
                acc[k], m, _mm512_loadu_si512((const void *)(p + 8 * k)), 0xF8);
    }
    for (k = 0; k < nv; k++)
        _mm512_storeu_si512((void *)(out + 8 * k), acc[k]);
}

CT_TAB_512 static int table_get_avx512(uint64_t *out, const uint64_t *tab,
                                       int stride, int words, int n,
                                       uint64_t idx)
{
    int j;

    for (j = 0; j + 40 <= words; j += 40)
        block_avx512(out + j, tab + j, stride, 5, n, idx);
    switch ((words - j) / 8) {
    case 4:
        block_avx512(out + j, tab + j, stride, 4, n, idx);
        return j + 32;
    case 3:
        block_avx512(out + j, tab + j, stride, 3, n, idx);
        return j + 24;
    case 2:
        block_avx512(out + j, tab + j, stride, 2, n, idx);
        return j + 16;
    case 1:
        block_avx512(out + j, tab + j, stride, 1, n, idx);
        return j + 8;
    default:
        return j;
    }
}

CT_TAB_256 static inline __attribute__((always_inline)) void
block_avx2(uint64_t *out, const uint64_t *p, int stride, int nv, int n,
           uint64_t idx)
{
    const __m256i want = _mm256_set1_epi64x((long long)idx);
    const __m256i one = _mm256_set1_epi64x(1);
    __m256i cnt = _mm256_setzero_si256();
    __m256i acc[4];
    int i, k;

    for (k = 0; k < nv; k++)
        acc[k] = _mm256_setzero_si256();
    for (i = 0; i < n; i++, p += stride) {
        const __m256i m = _mm256_cmpeq_epi64(cnt, want);

        cnt = _mm256_add_epi64(cnt, one);
        for (k = 0; k < nv; k++)
            acc[k] = _mm256_or_si256(
                acc[k],
                _mm256_and_si256(
                    m, _mm256_loadu_si256((const __m256i *)(p + 4 * k))));
    }
    for (k = 0; k < nv; k++)
        _mm256_storeu_si256((__m256i *)(out + 4 * k), acc[k]);
}

CT_TAB_256 static int table_get_avx2(uint64_t *out, const uint64_t *tab,
                                     int stride, int words, int n,
                                     uint64_t idx)
{
    int j;

    for (j = 0; j + 16 <= words; j += 16)
        block_avx2(out + j, tab + j, stride, 4, n, idx);
    if (j + 8 <= words) {
        block_avx2(out + j, tab + j, stride, 2, n, idx);
        j += 8;
    }
    return j;
}

static int table_get_vec(uint64_t *out, const uint64_t *tab, int stride,
                         int words, int n, uint64_t idx)
{
    const __m128i want = _mm_set1_epi32((int)idx); /* 行号小于 2^32，比 32 位即可 */
    const __m128i one = _mm_set1_epi32(1);
    int i, j;

    for (j = 0; j + 4 <= words; j += 4) {
        const uint64_t *p = tab + j;
        __m128i cnt = _mm_setzero_si128();
        __m128i a0 = _mm_setzero_si128();
        __m128i a1 = _mm_setzero_si128();

        for (i = 0; i < n; i++, p += stride) {
            const __m128i m = _mm_cmpeq_epi32(cnt, want);

            cnt = _mm_add_epi32(cnt, one);
            a0 = _mm_or_si128(
                a0, _mm_and_si128(m, _mm_loadu_si128((const __m128i *)p)));
            a1 = _mm_or_si128(
                a1,
                _mm_and_si128(m, _mm_loadu_si128((const __m128i *)(p + 2))));
        }
        _mm_storeu_si128((__m128i *)(out + j), a0);
        _mm_storeu_si128((__m128i *)(out + j + 2), a1);
    }
    return j;
}

#elif defined(CT_TAB_NEON)

static int table_get_vec(uint64_t *out, const uint64_t *tab, int stride,
                         int words, int n, uint64_t idx)
{
    const uint64x2_t want = vdupq_n_u64(idx);
    const uint64x2_t one = vdupq_n_u64(1);
    int i, j;

    for (j = 0; j + 8 <= words; j += 8) {
        const uint64_t *p = tab + j;
        uint64x2_t cnt = vdupq_n_u64(0);
        uint64x2_t a0 = vdupq_n_u64(0), a1 = a0, a2 = a0, a3 = a0;

        for (i = 0; i < n; i++, p += stride) {
            const uint64x2_t m = vceqq_u64(cnt, want);

            cnt = vaddq_u64(cnt, one);
            a0 = vbslq_u64(m, vld1q_u64(p), a0);
            a1 = vbslq_u64(m, vld1q_u64(p + 2), a1);
            a2 = vbslq_u64(m, vld1q_u64(p + 4), a2);
            a3 = vbslq_u64(m, vld1q_u64(p + 6), a3);
        }
        vst1q_u64(out + j, a0);
        vst1q_u64(out + j + 2, a1);
        vst1q_u64(out + j + 4, a2);
        vst1q_u64(out + j + 6, a3);
    }
    return j;
}

#endif

void cl_ct_table_get(uint64_t *out, const uint64_t *tab, int stride, int words,
                     int n, uint32_t idx)
{
    const uint64_t want = cl_ct_barrier(idx);
    const int full = (words + 7) & ~7;
    int done = 0;

    if (full <= stride)
        words = full; /* 免去逐字处理的尾部 */
#if defined(CT_TAB_X86)
    {
        const uint32_t f = cl_cpu_features();

        if (f & CL_CPU_AVX512IFMA) /* 有 IFMA 的 CPU 都有 F/DQ */
            done = table_get_avx512(out, tab, stride, words, n, want);
        else if (f & CL_CPU_AVX2)
            done = table_get_avx2(out, tab, stride, words, n, want);
        else
            done = table_get_vec(out, tab, stride, words, n, want);
    }
#elif defined(CT_TAB_NEON)
    done = table_get_vec(out, tab, stride, words, n, want);
#endif
    table_get_words(out, tab, stride, done, words, n, want);
}
