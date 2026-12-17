/*
 * GCM GHASH via PCLMULQDQ。
 * 乘法取自 Intel Carry-Less Multiplication 白皮书；
 * 多块聚合先累加 256-bit 未约化积，再单次 <<1+reduce（GF(2) 线性）。
 */
#include "symmetric/gcm_hw.h"
#include "symmetric/cipher_internal.h"
#include "common/common.h"
#include "common/cpu.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define CL_GCM_CLMUL 1
#include <emmintrin.h>
#include <tmmintrin.h>
#include <wmmintrin.h>
#elif defined(__aarch64__)
#define CL_GCM_PMULL 1
#include <arm_neon.h>
#endif

int cl_gcm_clmul_available(void)
{
#if defined(CL_GCM_CLMUL)
    return (cl_cpu_features() & CL_CPU_PCLMUL) ? 1 : 0;
#elif defined(CL_GCM_PMULL)
    return (cl_cpu_features() & CL_CPU_ARM_PMULL) ? 1 : 0;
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
#elif defined(CL_GCM_PMULL)

/* ARMv8 PMULL：算法对齐上方 x86 PCLMUL（Gueron byte-swap 域 + <<1 约化） */
/* 字节移位：对齐 x86 _mm_slli/srli_si128（vext 立即数须为常量） */
#define GCM_PMULL_SLLI4(x)  vextq_u8(vdupq_n_u8(0), (x), 12)
#define GCM_PMULL_SLLI8(x)  vextq_u8(vdupq_n_u8(0), (x), 8)
#define GCM_PMULL_SLLI12(x) vextq_u8(vdupq_n_u8(0), (x), 4)
#define GCM_PMULL_SRLI4(x)  vextq_u8((x), vdupq_n_u8(0), 4)
#define GCM_PMULL_SRLI8(x)  vextq_u8((x), vdupq_n_u8(0), 8)
#define GCM_PMULL_SRLI12(x) vextq_u8((x), vdupq_n_u8(0), 12)

/* 直出 pmull，避免 vgetq_lane→GPR 往返（M4 上 GHASH 的主要开销） */
static inline uint8x16_t gcm_pmull_00(uint8x16_t a, uint8x16_t b)
{
    uint8x16_t r;
    __asm__("pmull %0.1q, %1.1d, %2.1d" : "=w"(r) : "w"(a), "w"(b));
    return r;
}

static inline uint8x16_t gcm_pmull_11(uint8x16_t a, uint8x16_t b)
{
    uint8x16_t r;
    __asm__("pmull2 %0.1q, %1.2d, %2.2d" : "=w"(r) : "w"(a), "w"(b));
    return r;
}

static inline uint8x16_t gcm_pmull_bswap_mask(void)
{
    static const uint8_t idx[16] = { 15, 14, 13, 12, 11, 10, 9, 8,
                                     7, 6, 5, 4, 3, 2, 1, 0 };
    return vld1q_u8(idx);
}

static inline uint8x16_t gcm_pmull_bswap_m(uint8x16_t x, uint8x16_t m)
{
    return vqtbl1q_u8(x, m);
}

static void gcm_pmull_store(uint8x16_t y, uint64_t *y_hi, uint64_t *y_lo)
{
    *y_lo = vgetq_lane_u64(vreinterpretq_u64_u8(y), 0);
    *y_hi = vgetq_lane_u64(vreinterpretq_u64_u8(y), 1);
}

static uint8x16_t gcm_pmull_from_words(uint64_t hi, uint64_t lo)
{
    return vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)));
}

static void gcm_pmull_prod(uint8x16_t a, uint8x16_t b, uint8x16_t *lo,
                           uint8x16_t *hi)
{
    /* Karatsuba：3×pmull 代替 4×（M4 上 GHASH 热路径） */
    uint8x16_t t0 = gcm_pmull_00(a, b);
    uint8x16_t t1 = gcm_pmull_11(a, b);
    uint8x16_t aa = veorq_u8(a, vextq_u8(a, a, 8)); /* a.lo ^ a.hi */
    uint8x16_t bb = veorq_u8(b, vextq_u8(b, b, 8)); /* b.lo ^ b.hi */
    uint8x16_t t2 = gcm_pmull_00(aa, bb);
    uint8x16_t mid = veorq_u8(veorq_u8(t2, t0), t1);

    *lo = veorq_u8(t0, GCM_PMULL_SLLI8(mid));
    *hi = veorq_u8(t1, GCM_PMULL_SRLI8(mid));
}

static inline uint32x4_t gcm_eor3_u32(uint32x4_t a, uint32x4_t b, uint32x4_t c)
{
    /* EOR3：编译期 +sha3；调用方按 CL_CPU_ARM_SHA3 择路 */
    return vreinterpretq_u32_u64(
        veor3q_u64(vreinterpretq_u64_u32(a), vreinterpretq_u64_u32(b),
                   vreinterpretq_u64_u32(c)));
}

static uint8x16_t gcm_pmull_reduce_ex(uint8x16_t t3, uint8x16_t t6, int use_eor3)
{
    uint32x4_t x3 = vreinterpretq_u32_u8(t3);
    uint32x4_t x6 = vreinterpretq_u32_u8(t6);
    uint32x4_t t7 = vshrq_n_u32(x3, 31);
    uint32x4_t t8 = vshrq_n_u32(x6, 31);
    uint32x4_t t9;

    x3 = vshlq_n_u32(x3, 1);
    x6 = vshlq_n_u32(x6, 1);
    t9 = vreinterpretq_u32_u8(GCM_PMULL_SLLI4(vreinterpretq_u8_u32(t7)));
    t8 = vreinterpretq_u32_u8(GCM_PMULL_SLLI4(vreinterpretq_u8_u32(t8)));
    t7 = vreinterpretq_u32_u8(GCM_PMULL_SRLI12(vreinterpretq_u8_u32(t7)));
    t8 = vorrq_u32(t8, t7);
    x3 = vorrq_u32(x3, t9);
    x6 = vorrq_u32(x6, t8);

    t7 = vshlq_n_u32(x3, 31);
    t8 = vshlq_n_u32(x3, 30);
    t9 = vshlq_n_u32(x3, 25);
    t7 = use_eor3 ? gcm_eor3_u32(t7, t8, t9) : veorq_u32(veorq_u32(t7, t8), t9);
    t8 = vreinterpretq_u32_u8(GCM_PMULL_SRLI4(vreinterpretq_u8_u32(t7)));
    t7 = vreinterpretq_u32_u8(GCM_PMULL_SLLI12(vreinterpretq_u8_u32(t7)));
    x3 = veorq_u32(x3, t7);

    {
        uint32x4_t t2 = vshrq_n_u32(x3, 1);
        uint32x4_t t4 = vshrq_n_u32(x3, 2);
        uint32x4_t t5 = vshrq_n_u32(x3, 7);

        t2 = use_eor3 ? gcm_eor3_u32(t2, t4, t5)
                      : veorq_u32(veorq_u32(t2, t4), t5);
        t2 = veorq_u32(t2, t8);
        x3 = veorq_u32(x3, t2);
    }
    return veorq_u8(vreinterpretq_u8_u32(x6), vreinterpretq_u8_u32(x3));
}

static uint8x16_t gcm_pmull_reduce(uint8x16_t t3, uint8x16_t t6)
{
    return gcm_pmull_reduce_ex(t3, t6,
                               (cl_cpu_features() & CL_CPU_ARM_SHA3) ? 1 : 0);
}

static uint8x16_t gcm_pmull_gfmul(uint8x16_t a, uint8x16_t b)
{
    uint8x16_t lo, hi;

    gcm_pmull_prod(a, b, &lo, &hi);
    return gcm_pmull_reduce(lo, hi);
}

void cl_gcm_clmul_mul(uint64_t *y_hi, uint64_t *y_lo, uint64_t h_hi,
                      uint64_t h_lo)
{
    uint8x16_t y = gcm_pmull_from_words(*y_hi, *y_lo);
    uint8x16_t h = gcm_pmull_from_words(h_hi, h_lo);

    y = gcm_pmull_gfmul(y, h);
    gcm_pmull_store(y, y_hi, y_lo);
}

void cl_gcm_clmul_init_powers(uint64_t h_hi, uint64_t h_lo,
                              uint64_t pow_hi[CL_GCM_H_POWERS],
                              uint64_t pow_lo[CL_GCM_H_POWERS])
{
    uint8x16_t h = gcm_pmull_from_words(h_hi, h_lo);
    uint8x16_t cur = h;
    int i;

    for (i = 0; i < CL_GCM_H_POWERS; i++) {
        gcm_pmull_store(cur, &pow_hi[i], &pow_lo[i]);
        if (i + 1 < CL_GCM_H_POWERS)
            cur = gcm_pmull_gfmul(cur, h);
    }
}

static void gcm_pmull_acc(uint8x16_t *lo, uint8x16_t *hi, uint8x16_t a,
                          uint8x16_t b)
{
    uint8x16_t p0, p1;

    gcm_pmull_prod(a, b, &p0, &p1);
    *lo = veorq_u8(*lo, p0);
    *hi = veorq_u8(*hi, p1);
}

/* hp[0]=H^1 .. hp[n-1]=H^n；bswap 掩码由调用方预载 */
static void gcm_pmull_update_n_hp(uint8x16_t *y, const uint8x16_t *hp, int n,
                                  const uint8_t *data, uint8x16_t bswap,
                                  int use_eor3)
{
    uint8x16_t lo = vdupq_n_u8(0);
    uint8x16_t hi = vdupq_n_u8(0);
    int i;

    gcm_pmull_acc(&lo, &hi,
                  veorq_u8(*y, gcm_pmull_bswap_m(vld1q_u8(data), bswap)),
                  hp[n - 1]);
    for (i = 1; i < n; i++)
        gcm_pmull_acc(&lo, &hi,
                      gcm_pmull_bswap_m(vld1q_u8(data + (size_t)i * 16u),
                                        bswap),
                      hp[n - 1 - i]);
    *y = gcm_pmull_reduce_ex(lo, hi, use_eor3);
}

void cl_gcm_clmul_update_blocks(uint64_t *y_hi, uint64_t *y_lo,
                                const uint64_t pow_hi[CL_GCM_H_POWERS],
                                const uint64_t pow_lo[CL_GCM_H_POWERS],
                                const uint8_t *data, size_t nblocks)
{
    uint8x16_t y = gcm_pmull_from_words(*y_hi, *y_lo);
    uint8x16_t hp[CL_GCM_H_POWERS];
    uint8x16_t h1;
    uint8x16_t bswap = gcm_pmull_bswap_mask();
    size_t i = 0;
    int k;
    int use_eor3 = (cl_cpu_features() & CL_CPU_ARM_SHA3) ? 1 : 0;

    /* 预载 H^1..H^32，大块少约化 */
    for (k = 0; k < CL_GCM_H_POWERS; k++)
        hp[k] = gcm_pmull_from_words(pow_hi[k], pow_lo[k]);
    h1 = hp[0];

    while (i + 32u <= nblocks) {
        gcm_pmull_update_n_hp(&y, hp, 32, data + i * 16u, bswap, use_eor3);
        i += 32u;
    }
    while (i + 16u <= nblocks) {
        gcm_pmull_update_n_hp(&y, hp, 16, data + i * 16u, bswap, use_eor3);
        i += 16u;
    }
    while (i + 8u <= nblocks) {
        gcm_pmull_update_n_hp(&y, hp, 8, data + i * 16u, bswap, use_eor3);
        i += 8u;
    }
    if (i + 4u <= nblocks) {
        gcm_pmull_update_n_hp(&y, hp, 4, data + i * 16u, bswap, use_eor3);
        i += 4u;
    }
    for (; i < nblocks; i++) {
        uint8x16_t x = gcm_pmull_bswap_m(vld1q_u8(data + i * 16u), bswap);
        uint8x16_t lo, hi;

        gcm_pmull_prod(veorq_u8(y, x), h1, &lo, &hi);
        y = gcm_pmull_reduce_ex(lo, hi, use_eor3);
    }
    gcm_pmull_store(y, y_hi, y_lo);
}

size_t cl_gcm_arm_crypt(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t len,
                        uint64_t *y_hi, uint64_t *y_lo,
                        const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                        const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                        int encrypt)
{
    if (ctx == NULL || !aes_is_arm(ctx) || !cl_gcm_clmul_available())
        return 0;
    /*
     * aes_gcm_arm64.S（寄存器 GHASH+Karatsuba）在 M4 上仍慢于串行 CTR+H^32；默认关。
     * -DCL_GCM_ARM64_ASM=1 强制 asm。
     */
#if !defined(CL_GCM_ARM64_ASM)
    (void)counter;
    (void)in;
    (void)out;
    (void)len;
    (void)y_hi;
    (void)y_lo;
    (void)h_pow_hi;
    (void)h_pow_lo;
    (void)encrypt;
    return 0;
#else
    {
        size_t n = len - (len % 128u);
        ClAesGcmBlk8 p;

        if (n == 0)
            return 0;
        p.rk = ctx->rk;
        p.in = in;
        p.out = out;
        p.counter = counter;
        p.y_hi = y_hi;
        p.y_lo = y_lo;
        p.pow_hi = h_pow_hi;
        p.pow_lo = h_pow_lo;
        p.rounds = ctx->rounds;
        p.encrypt = encrypt;
        p.hash_src = NULL;
        p.nbytes = n;
        cl_aes_gcm_arm64_crypt8(&p);
        return n;
    }
#endif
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

size_t cl_gcm_arm_crypt(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t len,
                        uint64_t *y_hi, uint64_t *y_lo,
                        const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                        const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                        int encrypt)
{
    (void)ctx;
    (void)counter;
    (void)in;
    (void)out;
    (void)len;
    (void)y_hi;
    (void)y_lo;
    (void)h_pow_hi;
    (void)h_pow_lo;
    (void)encrypt;
    return 0;
}
#endif
