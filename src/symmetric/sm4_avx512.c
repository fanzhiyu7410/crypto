/*
 * SM4 16 块：AVX-512 + GFNI。一个 ZMM 放 16 个 32 位字，
 * S 盒两条 vgf2p8affine*，线性层用 vprold。无 SM4-NI。
 */
#include "symmetric/sm4_hw.h"

#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))

#include <immintrin.h>

#pragma GCC target("avx512f,avx512bw,avx512vl,gfni,avx2,ssse3")

static const uint8_t SM4_BSWAP32[16] = {
    0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04,
    0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c
};

/* 矩阵字节低地址在前，与 vgf2p8affineqb 的 qword 布局一致 */
static const uint64_t SM4_GFNI_PRE64 = 0x34ac259e022dbc52ULL;
static const uint64_t SM4_GFNI_POST64 = 0xd72d8e511e6c8b19ULL;

static inline __m128i cl_load4w(const uint8_t *p, __m128i bswap, __m128i *w0,
                                __m128i *w1, __m128i *w2, __m128i *w3)
{
    __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)p), bswap);
    __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + 16)), bswap);
    __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + 32)), bswap);
    __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + 48)), bswap);
    __m128i t0 = _mm_unpacklo_epi32(m0, m1);
    __m128i t1 = _mm_unpackhi_epi32(m0, m1);
    __m128i t2 = _mm_unpacklo_epi32(m2, m3);
    __m128i t3 = _mm_unpackhi_epi32(m2, m3);
    *w0 = _mm_unpacklo_epi64(t0, t2);
    *w1 = _mm_unpackhi_epi64(t0, t2);
    *w2 = _mm_unpacklo_epi64(t1, t3);
    *w3 = _mm_unpackhi_epi64(t1, t3);
    return bswap;
}

static inline __m512i cl_pack16(__m128i a, __m128i b, __m128i c, __m128i d)
{
    __m256i lo = _mm256_inserti128_si256(_mm256_castsi128_si256(a), b, 1);
    __m256i hi = _mm256_inserti128_si256(_mm256_castsi128_si256(c), d, 1);
    return _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1);
}

static inline void cl_store4w(__m128i w0, __m128i w1, __m128i w2, __m128i w3,
                              __m128i bswap, uint8_t *p)
{
    __m128i t0 = _mm_unpacklo_epi32(w0, w1);
    __m128i t1 = _mm_unpackhi_epi32(w0, w1);
    __m128i t2 = _mm_unpacklo_epi32(w2, w3);
    __m128i t3 = _mm_unpackhi_epi32(w2, w3);
    _mm_storeu_si128((__m128i *)(void *)p,
                     _mm_shuffle_epi8(_mm_unpacklo_epi64(t0, t2), bswap));
    _mm_storeu_si128((__m128i *)(void *)(p + 16),
                     _mm_shuffle_epi8(_mm_unpackhi_epi64(t0, t2), bswap));
    _mm_storeu_si128((__m128i *)(void *)(p + 32),
                     _mm_shuffle_epi8(_mm_unpacklo_epi64(t1, t3), bswap));
    _mm_storeu_si128((__m128i *)(void *)(p + 48),
                     _mm_shuffle_epi8(_mm_unpackhi_epi64(t1, t3), bswap));
}

static inline void cl_store16(__m512i w0, __m512i w1, __m512i w2, __m512i w3,
                              __m128i bswap, uint8_t *p)
{
    __m256i y0 = _mm512_castsi512_si256(w0);
    __m256i y1 = _mm512_castsi512_si256(w1);
    __m256i y2 = _mm512_castsi512_si256(w2);
    __m256i y3 = _mm512_castsi512_si256(w3);
    cl_store4w(_mm256_castsi256_si128(y0), _mm256_castsi256_si128(y1),
               _mm256_castsi256_si128(y2), _mm256_castsi256_si128(y3), bswap, p);
    cl_store4w(_mm256_extracti128_si256(y0, 1), _mm256_extracti128_si256(y1, 1),
               _mm256_extracti128_si256(y2, 1), _mm256_extracti128_si256(y3, 1),
               bswap, p + 64);
    y0 = _mm512_extracti64x4_epi64(w0, 1);
    y1 = _mm512_extracti64x4_epi64(w1, 1);
    y2 = _mm512_extracti64x4_epi64(w2, 1);
    y3 = _mm512_extracti64x4_epi64(w3, 1);
    cl_store4w(_mm256_castsi256_si128(y0), _mm256_castsi256_si128(y1),
               _mm256_castsi256_si128(y2), _mm256_castsi256_si128(y3), bswap,
               p + 128);
    cl_store4w(_mm256_extracti128_si256(y0, 1), _mm256_extracti128_si256(y1, 1),
               _mm256_extracti128_si256(y2, 1), _mm256_extracti128_si256(y3, 1),
               bswap, p + 192);
}

static inline __m512i cl_sm4_L512(__m512i x)
{
    __m512i r = _mm512_xor_si512(_mm512_rol_epi32(x, 2), _mm512_rol_epi32(x, 10));
    r = _mm512_xor_si512(r, _mm512_rol_epi32(x, 18));
    r = _mm512_xor_si512(r, _mm512_rol_epi32(x, 24));
    return _mm512_xor_si512(x, r);
}

__attribute__((noinline))
void cl_sm4_crypt16_gfni512(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    __m128i bswap = _mm_loadu_si128((const __m128i *)(const void *)SM4_BSWAP32);
    __m512i pre = _mm512_set1_epi64((long long)SM4_GFNI_PRE64);
    __m512i post = _mm512_set1_epi64((long long)SM4_GFNI_POST64);
    __m128i a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3;
    __m512i x0, x1, x2, x3;
    int i;

    cl_load4w(in, bswap, &a0, &a1, &a2, &a3);
    cl_load4w(in + 64, bswap, &b0, &b1, &b2, &b3);
    cl_load4w(in + 128, bswap, &c0, &c1, &c2, &c3);
    cl_load4w(in + 192, bswap, &d0, &d1, &d2, &d3);
    x0 = cl_pack16(a0, b0, c0, d0);
    x1 = cl_pack16(a1, b1, c1, d1);
    x2 = cl_pack16(a2, b2, c2, d2);
    x3 = cl_pack16(a3, b3, c3, d3);

    for (i = 0; i < 32; i++) {
        __m512i t = _mm512_xor_si512(x1, x2);
        t = _mm512_xor_si512(t, x3);
        t = _mm512_xor_si512(t, _mm512_set1_epi32((int)rk[i]));
        t = _mm512_gf2p8affine_epi64_epi8(t, pre, 0x65);
        t = _mm512_gf2p8affineinv_epi64_epi8(t, post, 0xD3);
        t = cl_sm4_L512(t);
        t = _mm512_xor_si512(x0, t);
        x0 = x1;
        x1 = x2;
        x2 = x3;
        x3 = t;
    }
    cl_store16(x3, x2, x1, x0, bswap, out);
}

/*
 * 单块 GFNI。S 盒输入提前折进 prk，线性层用 vprold。
 * 最后两轮不再读 rk[32]/rk[33]（那两次只喂给丢弃的下一轮输入）。
 */
__attribute__((noinline))
void cl_sm4_crypt1_gfni512(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    static const uint8_t pre_b[16] = {
        0x52, 0xbc, 0x2d, 0x02, 0x9e, 0x25, 0xac, 0x34,
        0x52, 0xbc, 0x2d, 0x02, 0x9e, 0x25, 0xac, 0x34};
    static const uint8_t post_b[16] = {
        0x19, 0x8b, 0x6c, 0x1e, 0x51, 0x8e, 0x2d, 0xd7,
        0x19, 0x8b, 0x6c, 0x1e, 0x51, 0x8e, 0x2d, 0xd7};
    static const uint8_t bswap[16] = {
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12};
    const uint32_t *rkp = rk;

    __asm__ volatile(
        "vmovdqu %3, %%xmm14\n\t"
        "vmovdqu %4, %%xmm15\n\t"
        "vmovdqu (%1), %%xmm0\n\t"
        "vpshufb %5, %%xmm0, %%xmm0\n\t"
        "vpsrldq $4, %%xmm0, %%xmm3\n\t"
        "vpsrldq $8, %%xmm0, %%xmm4\n\t"
        "vpsrldq $12, %%xmm0, %%xmm5\n\t"
        "vmovdqa %%xmm0, %%xmm2\n\t"
        "vmovd (%0), %%xmm1\n\t"
        "vpxor %%xmm3, %%xmm1, %%xmm1\n\t"
        "vpxor %%xmm4, %%xmm1, %%xmm1\n\t"
        "vpxor %%xmm5, %%xmm1, %%xmm1\n\t"
        "vmovd 4(%0), %%xmm11\n\t"
        "vpxor %%xmm4, %%xmm11, %%xmm11\n\t"
        "vpxor %%xmm5, %%xmm11, %%xmm11\n\t"
        ".macro sm4rd ld\n\t"
        ".if \\ld\n\t"
        "vmovd 8(%0), %%xmm6\n\t"
        "vpxor %%xmm5, %%xmm6, %%xmm6\n\t"
        ".else\n\t"
        "vpxor %%xmm6, %%xmm6, %%xmm6\n\t"
        ".endif\n\t"
        "vgf2p8affineqb $0x65, %%xmm14, %%xmm1, %%xmm0\n\t"
        "vgf2p8affineinvqb $0xD3, %%xmm15, %%xmm0, %%xmm0\n\t"
        "vprold $2, %%xmm0, %%xmm7\n\t"
        "vprold $10, %%xmm0, %%xmm8\n\t"
        "vprold $18, %%xmm0, %%xmm9\n\t"
        "vprold $24, %%xmm0, %%xmm10\n\t"
        "vpxor %%xmm8, %%xmm7, %%xmm7\n\t"
        "vpxor %%xmm10, %%xmm9, %%xmm9\n\t"
        "vpxor %%xmm2, %%xmm0, %%xmm0\n\t"
        "vpxor %%xmm9, %%xmm7, %%xmm7\n\t"
        "vpxor %%xmm7, %%xmm0, %%xmm0\n\t"
        "vpxor %%xmm0, %%xmm11, %%xmm1\n\t"
        "vpxor %%xmm0, %%xmm6, %%xmm11\n\t"
        "vmovdqa %%xmm3, %%xmm2\n\t"
        "vmovdqa %%xmm4, %%xmm3\n\t"
        "vmovdqa %%xmm5, %%xmm4\n\t"
        "vmovdqa %%xmm0, %%xmm5\n\t"
        "addq $4, %0\n\t"
        ".endm\n\t"
        ".rept 30\n\t"
        "sm4rd 1\n\t"
        ".endr\n\t"
        "sm4rd 0\n\t"
        "sm4rd 0\n\t"
        ".purgem sm4rd\n\t"
        "vpunpckldq %%xmm4, %%xmm5, %%xmm0\n\t"
        "vpunpckldq %%xmm2, %%xmm3, %%xmm1\n\t"
        "vpunpcklqdq %%xmm1, %%xmm0, %%xmm0\n\t"
        "vpshufb %5, %%xmm0, %%xmm0\n\t"
        "vmovdqu %%xmm0, (%2)\n\t"
        : "+r"(rkp)
        : "r"(in), "r"(out), "m"(pre_b), "m"(post_b), "m"(bswap)
        : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
}

#endif
