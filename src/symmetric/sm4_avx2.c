/*
 * SM4 多块加密：AVX2 向量 S 盒。
 * 每轮把 8 或 16 个块的同一字放进 YMM，S 盒按字节并行：
 *   - GFNI：仿射 + AES 域求逆（vgf2p8affineqb / affineinvqb）
 *   - 否则 AVX2+AES-NI：半字节 vpshufb 仿射，AESENCLAST 做 SubBytes
 * 线性层 L 用字节旋转和 32 位移位。单块另有 XMM GFNI / AES-NI。
 * 常量表已对全部 256 个 S 盒值核对。无 SM4-NI。
 */
#include "symmetric/sm4_hw.h"

#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))

#include <immintrin.h>

/* 整个翻译单元打开 AVX2/AES-NI/GFNI，辅助函数才能内联进两条路径。
 * 运行时仍按 CPUID 选择入口，AES-NI 函数本身不发 GFNI 指令。 */
#pragma GCC target("avx2,ssse3,aes,gfni")

#define CL_AINLINE static inline __attribute__((always_inline))

/* 每字节低 4 位查表，表内字节序与 vpshufb 索引一致 */
static const uint8_t SM4_M1L[16] = {
    0x01, 0x07, 0x72, 0x74, 0xe4, 0xe2, 0x97, 0x91,
    0x57, 0x51, 0x24, 0x22, 0xb2, 0xb4, 0xc1, 0xc7
};
static const uint8_t SM4_M1H[16] = {
    0x00, 0xa2, 0x49, 0xeb, 0x09, 0xab, 0x40, 0xe2,
    0x12, 0xb0, 0x5b, 0xf9, 0x1b, 0xb9, 0x52, 0xf0
};
static const uint8_t SM4_M2L[16] = {
    0x34, 0x08, 0x9d, 0xa1, 0xce, 0xf2, 0x67, 0x5b,
    0x82, 0xbe, 0x2b, 0x17, 0x78, 0x44, 0xd1, 0xed
};
static const uint8_t SM4_M2H[16] = {
    0x00, 0xdc, 0xaf, 0x73, 0xdd, 0x01, 0x72, 0xae,
    0xbf, 0x63, 0x10, 0xcc, 0x62, 0xbe, 0xcd, 0x11
};
/* AESENCLAST 前的逆 ShiftRows，抵消其自带的 ShiftRows */
static const uint8_t SM4_INV_SR[16] = {
    0x00, 0x0d, 0x0a, 0x07, 0x04, 0x01, 0x0e, 0x0b,
    0x08, 0x05, 0x02, 0x0f, 0x0c, 0x09, 0x06, 0x03
};
/* 32 位字循环左移 8/16/24，字内小端字节序 */
static const uint8_t SM4_ROL8[16] = {
    0x03, 0x00, 0x01, 0x02, 0x07, 0x04, 0x05, 0x06,
    0x0b, 0x08, 0x09, 0x0a, 0x0f, 0x0c, 0x0d, 0x0e
};
static const uint8_t SM4_ROL16[16] = {
    0x02, 0x03, 0x00, 0x01, 0x06, 0x07, 0x04, 0x05,
    0x0a, 0x0b, 0x08, 0x09, 0x0e, 0x0f, 0x0c, 0x0d
};
static const uint8_t SM4_ROL24[16] = {
    0x01, 0x02, 0x03, 0x00, 0x05, 0x06, 0x07, 0x04,
    0x09, 0x0a, 0x0b, 0x08, 0x0d, 0x0e, 0x0f, 0x0c
};
/* 块内 4 个大端字翻成主机字节序 */
static const uint8_t SM4_BSWAP32[16] = {
    0x03, 0x02, 0x01, 0x00, 0x07, 0x06, 0x05, 0x04,
    0x0b, 0x0a, 0x09, 0x08, 0x0f, 0x0e, 0x0d, 0x0c
};
/* GFNI 矩阵，每个 qword 重复一份。bit i 用字节 7-i */
static const uint8_t SM4_GFNI_PRE[8] = {
    0x52, 0xbc, 0x2d, 0x02, 0x9e, 0x25, 0xac, 0x34
};
static const uint8_t SM4_GFNI_POST[8] = {
    0x19, 0x8b, 0x6c, 0x1e, 0x51, 0x8e, 0x2d, 0xd7
};

CL_AINLINE __m128i cl_load_si128(const uint8_t *p)
{
    return _mm_loadu_si128((const __m128i *)(const void *)p);
}

CL_AINLINE __m128i cl_b128(const uint8_t p[16])
{
    return cl_load_si128(p);
}

CL_AINLINE __m256i cl_b256(const uint8_t p[16])
{
    return _mm256_broadcastsi128_si256(cl_b128(p));
}

CL_AINLINE __m256i cl_gfni_matrix(const uint8_t m[8])
{
    __m128i q = _mm_set_epi8((char)m[7], (char)m[6], (char)m[5], (char)m[4],
                             (char)m[3], (char)m[2], (char)m[1], (char)m[0],
                             (char)m[7], (char)m[6], (char)m[5], (char)m[4],
                             (char)m[3], (char)m[2], (char)m[1], (char)m[0]);
    return _mm256_broadcastsi128_si256(q);
}

/* L(B) = B ^ rol2 ^ rol10 ^ rol18 ^ rol24 */
CL_AINLINE __m256i cl_sm4_L(__m256i x, __m256i r8, __m256i r16,
                                            __m256i r24)
{
    __m256i y = _mm256_xor_si256(x, _mm256_shuffle_epi8(x, r8));
    y = _mm256_xor_si256(y, _mm256_shuffle_epi8(x, r16));
    y = _mm256_or_si256(_mm256_slli_epi32(y, 2), _mm256_srli_epi32(y, 30));
    return _mm256_xor_si256(x, _mm256_xor_si256(y, _mm256_shuffle_epi8(x, r24)));
}

CL_AINLINE __m256i cl_sm4_sbox_gfni(__m256i x, __m256i pre,
                                                         __m256i post)
{
    x = _mm256_gf2p8affine_epi64_epi8(x, pre, 0x65);
    return _mm256_gf2p8affineinv_epi64_epi8(x, post, 0xD3);
}

/*
 * 半字节仿射到 AES 域，AESENCLAST(InvShiftRows(x), 0x0f) = SubBytes(x) ^ 0x0f，
 * 再半字节仿射回 SM4。0x0f 已折进后表。
 */
CL_AINLINE __m256i cl_sm4_sbox_aesni(__m256i x, __m256i m1l,
                                                         __m256i m1h, __m256i m2l,
                                                         __m256i m2h, __m256i isr,
                                                         __m256i m0f)
{
    __m128i lo, hi, rk;
    __m256i y = _mm256_and_si256(x, m0f);
    y = _mm256_shuffle_epi8(m1l, y);
    x = _mm256_and_si256(_mm256_srli_epi64(x, 4), m0f);
    x = _mm256_xor_si256(_mm256_shuffle_epi8(m1h, x), y);
    x = _mm256_shuffle_epi8(x, isr);
    rk = _mm256_castsi256_si128(m0f);
    lo = _mm_aesenclast_si128(_mm256_castsi256_si128(x), rk);
    hi = _mm_aesenclast_si128(_mm256_extracti128_si256(x, 1), rk);
    x = _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
    y = _mm256_andnot_si256(x, m0f);
    y = _mm256_shuffle_epi8(m2l, y);
    x = _mm256_and_si256(_mm256_srli_epi64(x, 4), m0f);
    return _mm256_xor_si256(_mm256_shuffle_epi8(m2h, x), y);
}

/* 4 个块 -> 4 个 xmm，每个 xmm 是同一字位置的 4 个字 */
CL_AINLINE void cl_load4(const uint8_t *p, __m128i bswap,
                                          __m128i *w0, __m128i *w1, __m128i *w2,
                                          __m128i *w3)
{
    __m128i m0 = _mm_shuffle_epi8(cl_load_si128(p), bswap);
    __m128i m1 = _mm_shuffle_epi8(cl_load_si128(p + 16), bswap);
    __m128i m2 = _mm_shuffle_epi8(cl_load_si128(p + 32), bswap);
    __m128i m3 = _mm_shuffle_epi8(cl_load_si128(p + 48), bswap);
    __m128i t0 = _mm_unpacklo_epi32(m0, m1);
    __m128i t1 = _mm_unpackhi_epi32(m0, m1);
    __m128i t2 = _mm_unpacklo_epi32(m2, m3);
    __m128i t3 = _mm_unpackhi_epi32(m2, m3);
    *w0 = _mm_unpacklo_epi64(t0, t2);
    *w1 = _mm_unpackhi_epi64(t0, t2);
    *w2 = _mm_unpacklo_epi64(t1, t3);
    *w3 = _mm_unpackhi_epi64(t1, t3);
}

CL_AINLINE void cl_store4(__m128i w0, __m128i w1, __m128i w2,
                                           __m128i w3, __m128i bswap, uint8_t *p)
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

/* 低 128：块 0..3，高 128：块 4..7 */
CL_AINLINE void cl_load8(const uint8_t *p, __m128i bswap,
                                          __m256i *w0, __m256i *w1, __m256i *w2,
                                          __m256i *w3)
{
    __m128i a0, a1, a2, a3, b0, b1, b2, b3;
    cl_load4(p, bswap, &a0, &a1, &a2, &a3);
    cl_load4(p + 64, bswap, &b0, &b1, &b2, &b3);
    *w0 = _mm256_inserti128_si256(_mm256_castsi128_si256(a0), b0, 1);
    *w1 = _mm256_inserti128_si256(_mm256_castsi128_si256(a1), b1, 1);
    *w2 = _mm256_inserti128_si256(_mm256_castsi128_si256(a2), b2, 1);
    *w3 = _mm256_inserti128_si256(_mm256_castsi128_si256(a3), b3, 1);
}

CL_AINLINE void cl_store8(__m256i w0, __m256i w1, __m256i w2,
                                           __m256i w3, __m128i bswap, uint8_t *p)
{
    cl_store4(_mm256_castsi256_si128(w0), _mm256_castsi256_si128(w1),
              _mm256_castsi256_si128(w2), _mm256_castsi256_si128(w3), bswap, p);
    cl_store4(_mm256_extracti128_si256(w0, 1), _mm256_extracti128_si256(w1, 1),
              _mm256_extracti128_si256(w2, 1), _mm256_extracti128_si256(w3, 1),
              bswap, p + 64);
}

CL_AINLINE void cl_round_gfni(__m256i *x0, __m256i *x1,
                                                   __m256i *x2, __m256i *x3,
                                                   __m256i k, __m256i pre,
                                                   __m256i post, __m256i r8,
                                                   __m256i r16, __m256i r24)
{
    __m256i t = _mm256_xor_si256(*x1, *x2);
    t = _mm256_xor_si256(t, *x3);
    t = _mm256_xor_si256(t, k);
    t = cl_sm4_L(cl_sm4_sbox_gfni(t, pre, post), r8, r16, r24);
    t = _mm256_xor_si256(*x0, t);
    *x0 = *x1;
    *x1 = *x2;
    *x2 = *x3;
    *x3 = t;
}

CL_AINLINE void cl_round_aesni(__m256i *x0, __m256i *x1,
                                                   __m256i *x2, __m256i *x3,
                                                   __m256i k, __m256i m1l,
                                                   __m256i m1h, __m256i m2l,
                                                   __m256i m2h, __m256i isr,
                                                   __m256i m0f, __m256i r8,
                                                   __m256i r16, __m256i r24)
{
    __m256i t = _mm256_xor_si256(*x1, *x2);
    t = _mm256_xor_si256(t, *x3);
    t = _mm256_xor_si256(t, k);
    t = cl_sm4_sbox_aesni(t, m1l, m1h, m2l, m2h, isr, m0f);
    t = cl_sm4_L(t, r8, r16, r24);
    t = _mm256_xor_si256(*x0, t);
    *x0 = *x1;
    *x1 = *x2;
    *x2 = *x3;
    *x3 = t;
}

static void cl_prep_common(__m128i *bswap, __m256i *r8, __m256i *r16,
                                     __m256i *r24)
{
    *bswap = cl_b128(SM4_BSWAP32);
    *r8 = cl_b256(SM4_ROL8);
    *r16 = cl_b256(SM4_ROL16);
    *r24 = cl_b256(SM4_ROL24);
}

__attribute__((noinline))
void cl_sm4_crypt8_gfni(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    __m128i bswap;
    __m256i r8, r16, r24, pre, post;
    __m256i x0, x1, x2, x3;
    int i;

    cl_prep_common(&bswap, &r8, &r16, &r24);
    pre = cl_gfni_matrix(SM4_GFNI_PRE);
    post = cl_gfni_matrix(SM4_GFNI_POST);
    cl_load8(in, bswap, &x0, &x1, &x2, &x3);
#pragma GCC unroll 8
    for (i = 0; i < 32; i++) {
        __m256i k = _mm256_set1_epi32((int)rk[i]);
        cl_round_gfni(&x0, &x1, &x2, &x3, k, pre, post, r8, r16, r24);
    }
    /* 32 轮后寄存器回到 (X32,X33,X34,X35)，输出反序 */
    cl_store8(x3, x2, x1, x0, bswap, out);
}

__attribute__((noinline))
void cl_sm4_crypt16_gfni(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    __m128i bswap;
    __m256i r8, r16, r24, pre, post;
    __m256i a0, a1, a2, a3, b0, b1, b2, b3;
    int i;

    cl_prep_common(&bswap, &r8, &r16, &r24);
    pre = cl_gfni_matrix(SM4_GFNI_PRE);
    post = cl_gfni_matrix(SM4_GFNI_POST);
    cl_load8(in, bswap, &a0, &a1, &a2, &a3);
    cl_load8(in + 128, bswap, &b0, &b1, &b2, &b3);
    /* 不展开：两条链交错发出，避免编译器把第二路 GFNI 排到第一路后面 */
    for (i = 0; i < 32; i++) {
        __m256i k = _mm256_set1_epi32((int)rk[i]);
        __m256i ta = _mm256_xor_si256(a1, a2);
        __m256i tb = _mm256_xor_si256(b1, b2);
        __m256i ua, ub, va, vb;
        ta = _mm256_xor_si256(ta, a3);
        tb = _mm256_xor_si256(tb, b3);
        ta = _mm256_xor_si256(ta, k);
        tb = _mm256_xor_si256(tb, k);
        ta = _mm256_gf2p8affine_epi64_epi8(ta, pre, 0x65);
        tb = _mm256_gf2p8affine_epi64_epi8(tb, pre, 0x65);
        __asm__ __volatile__("" : "+v"(ta), "+v"(tb));
        ta = _mm256_gf2p8affineinv_epi64_epi8(ta, post, 0xD3);
        tb = _mm256_gf2p8affineinv_epi64_epi8(tb, post, 0xD3);
        __asm__ __volatile__("" : "+v"(ta), "+v"(tb));
        ua = _mm256_shuffle_epi8(ta, r8);
        ub = _mm256_shuffle_epi8(tb, r8);
        va = _mm256_shuffle_epi8(ta, r16);
        vb = _mm256_shuffle_epi8(tb, r16);
        ua = _mm256_xor_si256(ta, ua);
        ub = _mm256_xor_si256(tb, ub);
        ua = _mm256_xor_si256(ua, va);
        ub = _mm256_xor_si256(ub, vb);
        va = _mm256_shuffle_epi8(ta, r24);
        vb = _mm256_shuffle_epi8(tb, r24);
        ua = _mm256_or_si256(_mm256_slli_epi32(ua, 2), _mm256_srli_epi32(ua, 30));
        ub = _mm256_or_si256(_mm256_slli_epi32(ub, 2), _mm256_srli_epi32(ub, 30));
        ta = _mm256_xor_si256(ta, _mm256_xor_si256(ua, va));
        tb = _mm256_xor_si256(tb, _mm256_xor_si256(ub, vb));
        ta = _mm256_xor_si256(a0, ta);
        tb = _mm256_xor_si256(b0, tb);
        a0 = a1;
        a1 = a2;
        a2 = a3;
        a3 = ta;
        b0 = b1;
        b1 = b2;
        b2 = b3;
        b3 = tb;
    }
    cl_store8(a3, a2, a1, a0, bswap, out);
    cl_store8(b3, b2, b1, b0, bswap, out + 128);
}

__attribute__((noinline))
void cl_sm4_crypt8_aesni(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    __m128i bswap;
    __m256i r8, r16, r24, m1l, m1h, m2l, m2h, isr, m0f;
    __m256i x0, x1, x2, x3;
    int i;

    cl_prep_common(&bswap, &r8, &r16, &r24);
    m1l = cl_b256(SM4_M1L);
    m1h = cl_b256(SM4_M1H);
    m2l = cl_b256(SM4_M2L);
    m2h = cl_b256(SM4_M2H);
    isr = cl_b256(SM4_INV_SR);
    m0f = _mm256_set1_epi8(0x0f);
    cl_load8(in, bswap, &x0, &x1, &x2, &x3);
#pragma GCC unroll 4
    for (i = 0; i < 32; i++) {
        __m256i k = _mm256_set1_epi32((int)rk[i]);
        cl_round_aesni(&x0, &x1, &x2, &x3, k, m1l, m1h, m2l, m2h, isr, m0f, r8,
                       r16, r24);
    }
    cl_store8(x3, x2, x1, x0, bswap, out);
}

__attribute__((noinline))
void cl_sm4_crypt16_aesni(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    __m128i bswap;
    __m256i r8, r16, r24, m1l, m1h, m2l, m2h, isr, m0f;
    __m256i a0, a1, a2, a3, b0, b1, b2, b3;
    int i;

    cl_prep_common(&bswap, &r8, &r16, &r24);
    m1l = cl_b256(SM4_M1L);
    m1h = cl_b256(SM4_M1H);
    m2l = cl_b256(SM4_M2L);
    m2h = cl_b256(SM4_M2H);
    isr = cl_b256(SM4_INV_SR);
    m0f = _mm256_set1_epi8(0x0f);
    cl_load8(in, bswap, &a0, &a1, &a2, &a3);
    cl_load8(in + 128, bswap, &b0, &b1, &b2, &b3);
#pragma GCC unroll 2
    for (i = 0; i < 32; i++) {
        __m256i k = _mm256_set1_epi32((int)rk[i]);
        __m256i ta = _mm256_xor_si256(a1, a2);
        __m256i tb = _mm256_xor_si256(b1, b2);
        ta = _mm256_xor_si256(ta, a3);
        tb = _mm256_xor_si256(tb, b3);
        ta = _mm256_xor_si256(ta, k);
        tb = _mm256_xor_si256(tb, k);
        ta = cl_sm4_sbox_aesni(ta, m1l, m1h, m2l, m2h, isr, m0f);
        tb = cl_sm4_sbox_aesni(tb, m1l, m1h, m2l, m2h, isr, m0f);
        ta = cl_sm4_L(ta, r8, r16, r24);
        tb = cl_sm4_L(tb, r8, r16, r24);
        ta = _mm256_xor_si256(a0, ta);
        tb = _mm256_xor_si256(b0, tb);
        a0 = a1;
        a1 = a2;
        a2 = a3;
        a3 = ta;
        b0 = b1;
        b1 = b2;
        b2 = b3;
        b3 = tb;
    }
    cl_store8(a3, a2, a1, a0, bswap, out);
    cl_store8(b3, b2, b1, b0, bswap, out + 128);
}

/* 单块：四个字留在 xmm 低 dword。下一轮的 S 盒输入在本轮线性层之后用一条 xor 接上。 */
CL_AINLINE void cl_sm4_crypt1_step(__m128i t, __m128i *x0, __m128i *x1,
                                   __m128i *x2, __m128i *x3, __m128i *s,
                                   __m128i *prk, uint32_t rk2, __m128i r8,
                                   __m128i r16, __m128i r24)
{
    __m128i u = _mm_xor_si128(t, _mm_shuffle_epi8(t, r8));
    __m128i x4, x3rk;
    u = _mm_xor_si128(u, _mm_shuffle_epi8(t, r16));
    u = _mm_or_si128(_mm_slli_epi32(u, 2), _mm_srli_epi32(u, 30));
    x4 = _mm_xor_si128(*x0, _mm_xor_si128(t, _mm_xor_si128(u, _mm_shuffle_epi8(t, r24))));
    x3rk = _mm_xor_si128(*x3, _mm_cvtsi32_si128((int)rk2));
    *s = _mm_xor_si128(*prk, x4);
    *prk = _mm_xor_si128(x3rk, x4);
    *x0 = *x1;
    *x1 = *x2;
    *x2 = *x3;
    *x3 = x4;
}

CL_AINLINE void cl_sm4_crypt1_store(__m128i x0, __m128i x1, __m128i x2,
                                    __m128i x3, __m128i bswap, uint8_t *out)
{
    __m128i lo = _mm_unpacklo_epi32(x3, x2);
    __m128i hi = _mm_unpacklo_epi32(x1, x0);
    _mm_storeu_si128((__m128i *)(void *)out,
                     _mm_shuffle_epi8(_mm_unpacklo_epi64(lo, hi), bswap));
}

CL_AINLINE __m128i cl_sm4_sbox_aesni128(__m128i x, __m128i m1l, __m128i m1h,
                                        __m128i m2l, __m128i m2h, __m128i isr,
                                        __m128i m0f)
{
    __m128i y = _mm_and_si128(x, m0f);
    y = _mm_shuffle_epi8(m1l, y);
    x = _mm_and_si128(_mm_srli_epi64(x, 4), m0f);
    x = _mm_xor_si128(_mm_shuffle_epi8(m1h, x), y);
    x = _mm_shuffle_epi8(x, isr);
    x = _mm_aesenclast_si128(x, m0f);
    y = _mm_andnot_si128(x, m0f);
    y = _mm_shuffle_epi8(m2l, y);
    x = _mm_and_si128(_mm_srli_epi64(x, 4), m0f);
    return _mm_xor_si128(_mm_shuffle_epi8(m2h, x), y);
}

__attribute__((noinline))
void cl_sm4_crypt1_gfni(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    const __m128i pre = _mm_set1_epi64x((long long)0x34ac259e022dbc52ULL);
    const __m128i post = _mm_set1_epi64x((long long)0xd72d8e511e6c8b19ULL);
    const __m128i bswap = cl_b128(SM4_BSWAP32);
    const __m128i r8 = cl_b128(SM4_ROL8);
    const __m128i r16 = cl_b128(SM4_ROL16);
    const __m128i r24 = cl_b128(SM4_ROL24);
    __m128i x = _mm_shuffle_epi8(cl_load_si128(in), bswap);
    __m128i x0 = x;
    __m128i x1 = _mm_srli_si128(x, 4);
    __m128i x2 = _mm_srli_si128(x, 8);
    __m128i x3 = _mm_srli_si128(x, 12);
    __m128i prk = _mm_xor_si128(_mm_xor_si128(x2, x3), _mm_cvtsi32_si128((int)rk[1]));
    __m128i s = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(x1, x2), x3),
                              _mm_cvtsi32_si128((int)rk[0]));
    int i;

#pragma GCC unroll 8
    for (i = 0; i < 32; i++) {
        __m128i t = _mm_gf2p8affine_epi64_epi8(s, pre, 0x65);
        uint32_t rk2 = (i + 2 < 32) ? rk[i + 2] : 0;
        t = _mm_gf2p8affineinv_epi64_epi8(t, post, 0xD3);
        cl_sm4_crypt1_step(t, &x0, &x1, &x2, &x3, &s, &prk, rk2, r8, r16, r24);
    }
    cl_sm4_crypt1_store(x0, x1, x2, x3, bswap, out);
}

__attribute__((noinline))
void cl_sm4_crypt1_aesni(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    const __m128i bswap = cl_b128(SM4_BSWAP32);
    const __m128i r8 = cl_b128(SM4_ROL8);
    const __m128i r16 = cl_b128(SM4_ROL16);
    const __m128i r24 = cl_b128(SM4_ROL24);
    const __m128i m1l = cl_b128(SM4_M1L);
    const __m128i m1h = cl_b128(SM4_M1H);
    const __m128i m2l = cl_b128(SM4_M2L);
    const __m128i m2h = cl_b128(SM4_M2H);
    const __m128i isr = cl_b128(SM4_INV_SR);
    const __m128i m0f = _mm_set1_epi8(0x0f);
    __m128i x = _mm_shuffle_epi8(cl_load_si128(in), bswap);
    __m128i x0 = x;
    __m128i x1 = _mm_srli_si128(x, 4);
    __m128i x2 = _mm_srli_si128(x, 8);
    __m128i x3 = _mm_srli_si128(x, 12);
    __m128i prk = _mm_xor_si128(_mm_xor_si128(x2, x3), _mm_cvtsi32_si128((int)rk[1]));
    __m128i s = _mm_xor_si128(_mm_xor_si128(_mm_xor_si128(x1, x2), x3),
                              _mm_cvtsi32_si128((int)rk[0]));
    int i;

#pragma GCC unroll 4
    for (i = 0; i < 32; i++) {
        __m128i t = cl_sm4_sbox_aesni128(s, m1l, m1h, m2l, m2h, isr, m0f);
        uint32_t rk2 = (i + 2 < 32) ? rk[i + 2] : 0;
        cl_sm4_crypt1_step(t, &x0, &x1, &x2, &x3, &s, &prk, rk2, r8, r16, r24);
    }
    cl_sm4_crypt1_store(x0, x1, x2, x3, bswap, out);
}

#endif
