/*
 * AES VAES/AVX512 CTR + GCM 热路径（自研，C  intrinsic）。
 * 每 ZMM 并行 4 个 AES 块；每轮 4×ZMM = 16 块（256B）。
 */
#include "symmetric/aes_vaes.h"
#include "common/cpu.h"
#include "common/common.h"

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>

#if defined(_MSC_VER)
#define CL_BSWAP32(x) _byteswap_ulong(x)
#else
#define CL_BSWAP32(x) __builtin_bswap32(x)
#endif

/* 避免经 aes_ctr*_xor_blocks 回绕 */
void cl_aesni_ctr32_xor_n(const uint8_t *rk, int rounds, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks);
void cl_aesni_ctr_xor_n(const uint8_t *rk, int rounds, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks);

int cl_aes_vaes_available(void)
{
    uint32_t f = cl_cpu_features();
    return (f & CL_CPU_VAES) && (f & CL_CPU_AVX512) && (f & CL_CPU_AESNI) &&
           !cl_cpu_soft_forced();
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,vaes")))
#endif
static __m512i vaes_encrypt4(const AesCtx *ctx, __m512i blocks)
{
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
    __m512i k;
    int r;

    k = _mm512_broadcast_i32x4(rk[0]);
    blocks = _mm512_xor_si512(blocks, k);
    for (r = 1; r < ctx->rounds; r++) {
        k = _mm512_broadcast_i32x4(rk[r]);
        blocks = _mm512_aesenc_epi128(blocks, k);
    }
    k = _mm512_broadcast_i32x4(rk[ctx->rounds]);
    return _mm512_aesenclast_epi128(blocks, k);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f")))
#endif
static __m512i make_ctr32_4(const uint8_t counter[16], uint32_t base_be_plus)
{
    /* base_be_plus = 已 +1.. 的起始（第一个块的 BE ctr 值） */
    __m128i c0, c1, c2, c3;
    uint32_t t;

    c0 = _mm_loadu_si128((const __m128i *)counter);
    c1 = c0;
    c2 = c0;
    c3 = c0;
    t = base_be_plus;
    c0 = _mm_insert_epi32(c0, (int)CL_BSWAP32(t), 3);
    t++;
    c1 = _mm_insert_epi32(c1, (int)CL_BSWAP32(t), 3);
    t++;
    c2 = _mm_insert_epi32(c2, (int)CL_BSWAP32(t), 3);
    t++;
    c3 = _mm_insert_epi32(c3, (int)CL_BSWAP32(t), 3);
    return _mm512_inserti32x4(
        _mm512_inserti32x4(
            _mm512_inserti32x4(_mm512_castsi128_si512(c0), c1, 1), c2, 2),
        c3, 3);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,vaes")))
#endif
static void vaes_ctr32_16(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out)
{
    uint32_t ctr = cl_load_be32(counter + 12);
    __m512i b0, b1, b2, b3, ks;

    b0 = make_ctr32_4(counter, ctr + 1u);
    b1 = make_ctr32_4(counter, ctr + 5u);
    b2 = make_ctr32_4(counter, ctr + 9u);
    b3 = make_ctr32_4(counter, ctr + 13u);
    ctr += 16u;
    cl_store_be32(counter + 12, ctr);

    ks = vaes_encrypt4(ctx, b0);
    _mm512_storeu_si512(
        out, _mm512_xor_si512(ks, _mm512_loadu_si512((const void *)in)));
    ks = vaes_encrypt4(ctx, b1);
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 64),
        _mm512_xor_si512(ks, _mm512_loadu_si512((const void *)(in + 64))));
    ks = vaes_encrypt4(ctx, b2);
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 128),
        _mm512_xor_si512(ks, _mm512_loadu_si512((const void *)(in + 128))));
    ks = vaes_encrypt4(ctx, b3);
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 192),
        _mm512_xor_si512(ks, _mm512_loadu_si512((const void *)(in + 192))));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,vaes,aes")))
#endif
void cl_aes_vaes_ctr32_xor(const AesCtx *ctx, uint8_t counter[16],
                           const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i = 0;

    while (i + 16u <= nblocks) {
        vaes_ctr32_16(ctx, counter, in + i * 16u, out + i * 16u);
        i += 16u;
    }
    if (i < nblocks) {
        size_t left = nblocks - i;
        size_t nb = left - (left % 8u);
        if (nb > 0u)
            cl_aesni_ctr32_xor_n(ctx->rk, ctx->rounds, counter, in + i * 16u,
                                 out + i * 16u, nb);
        i += nb;
        for (; i < nblocks; i++) {
            uint8_t ks[16];
            uint32_t c = cl_load_be32(counter + 12) + 1u;
            size_t j;
            cl_store_be32(counter + 12, c);
            /* 单块走上下文加密（NI） */
            {
                const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
                __m128i s = _mm_loadu_si128((const __m128i *)counter);
                int r;
                s = _mm_xor_si128(s, rk[0]);
                for (r = 1; r < ctx->rounds; r++)
                    s = _mm_aesenc_si128(s, rk[r]);
                s = _mm_aesenclast_si128(s, rk[ctx->rounds]);
                _mm_storeu_si128((__m128i *)ks, s);
            }
            for (j = 0; j < 16; j++)
                out[i * 16u + j] = (uint8_t)(in[i * 16u + j] ^ ks[j]);
        }
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,vaes,ssse3")))
#endif
static void ctr128_inc_be(__m128i *ctr)
{
    const __m128i bswap =
        _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    __m128i t = _mm_shuffle_epi8(*ctr, bswap);
    unsigned long long lo = (unsigned long long)_mm_cvtsi128_si64(t);
    unsigned long long hi =
        (unsigned long long)_mm_cvtsi128_si64(_mm_srli_si128(t, 8));
    lo += 1ull;
    if (lo == 0)
        hi += 1ull;
    t = _mm_set_epi64x((long long)hi, (long long)lo);
    *ctr = _mm_shuffle_epi8(t, bswap);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,vaes,aes,ssse3")))
#endif
void cl_aes_vaes_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                         const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i = 0;
    __m128i ctr = _mm_loadu_si128((const __m128i *)counter);

    while (i + 16u <= nblocks) {
        __m128i c[16];
        __m512i b0, b1, b2, b3, ks;
        int j;

        for (j = 0; j < 16; j++) {
            c[j] = ctr; /* 先用当前值，再 +1（与 soft/AES-NI CTR 一致） */
            ctr128_inc_be(&ctr);
        }
        b0 = _mm512_inserti32x4(
            _mm512_inserti32x4(
                _mm512_inserti32x4(_mm512_castsi128_si512(c[0]), c[1], 1), c[2],
                2),
            c[3], 3);
        b1 = _mm512_inserti32x4(
            _mm512_inserti32x4(
                _mm512_inserti32x4(_mm512_castsi128_si512(c[4]), c[5], 1), c[6],
                2),
            c[7], 3);
        b2 = _mm512_inserti32x4(
            _mm512_inserti32x4(
                _mm512_inserti32x4(_mm512_castsi128_si512(c[8]), c[9], 1), c[10],
                2),
            c[11], 3);
        b3 = _mm512_inserti32x4(
            _mm512_inserti32x4(
                _mm512_inserti32x4(_mm512_castsi128_si512(c[12]), c[13], 1),
                c[14], 2),
            c[15], 3);
        ks = vaes_encrypt4(ctx, b0);
        _mm512_storeu_si512(
            out + i * 16u,
            _mm512_xor_si512(ks, _mm512_loadu_si512((const void *)(in + i * 16u))));
        ks = vaes_encrypt4(ctx, b1);
        _mm512_storeu_si512(
            (__m512i *)(void *)(out + i * 16u + 64),
            _mm512_xor_si512(
                ks, _mm512_loadu_si512((const void *)(in + i * 16u + 64))));
        ks = vaes_encrypt4(ctx, b2);
        _mm512_storeu_si512(
            (__m512i *)(void *)(out + i * 16u + 128),
            _mm512_xor_si512(
                ks, _mm512_loadu_si512((const void *)(in + i * 16u + 128))));
        ks = vaes_encrypt4(ctx, b3);
        _mm512_storeu_si512(
            (__m512i *)(void *)(out + i * 16u + 192),
            _mm512_xor_si512(
                ks, _mm512_loadu_si512((const void *)(in + i * 16u + 192))));
        i += 16u;
    }
    _mm_storeu_si128((__m128i *)counter, ctr);
    if (i < nblocks) {
        const uint8_t *pin = in + i * 16u;
        uint8_t *pout = out + i * 16u;
        size_t left = nblocks - i;
        size_t nb = left - (left % 8u);
        size_t k;

        if (nb > 0u) {
            cl_aesni_ctr_xor_n(ctx->rk, ctx->rounds, counter, pin, pout, nb);
            pin += nb * 16u;
            pout += nb * 16u;
            left -= nb;
        }
        for (k = 0; k < left; k++, pin += 16, pout += 16) {
            uint8_t ks[16];
            size_t j;
            int r;
            const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
            __m128i s = _mm_loadu_si128((const __m128i *)counter);
            s = _mm_xor_si128(s, rk[0]);
            for (r = 1; r < ctx->rounds; r++)
                s = _mm_aesenc_si128(s, rk[r]);
            s = _mm_aesenclast_si128(s, rk[ctx->rounds]);
            _mm_storeu_si128((__m128i *)ks, s);
            for (r = 15; r >= 0; r--) {
                if (++counter[r] != 0)
                    break;
            }
            for (j = 0; j < 16; j++)
                pout[j] = (uint8_t)(pin[j] ^ ks[j]);
        }
    }
}

int cl_aes_vaes_gcm_available(void)
{
    uint32_t f = cl_cpu_features();
    return cl_aes_vaes_available() && (f & CL_CPU_PCLMUL) != 0;
}

/* VEX 编码 PCLMUL（target 含 avx），可与 VAES 同窗无 SSE 切换惩罚 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx,pclmul,ssse3")))
#endif
static void ghash_prod_acc(__m128i a, __m128i b, __m128i *lo, __m128i *hi)
{
    __m128i t0 = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i t1 = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i t2 = _mm_clmulepi64_si128(a, b, 0x10);
    __m128i t3 = _mm_clmulepi64_si128(a, b, 0x01);
    __m128i mid = _mm_xor_si128(t2, t3);
    *lo = _mm_xor_si128(*lo, _mm_xor_si128(t0, _mm_slli_si128(mid, 8)));
    *hi = _mm_xor_si128(*hi, _mm_xor_si128(t1, _mm_srli_si128(mid, 8)));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx,pclmul,ssse3")))
#endif
static __m128i ghash_reduce(__m128i t3, __m128i t6)
{
    __m128i t7 = _mm_srli_epi32(t3, 31);
    __m128i t8 = _mm_srli_epi32(t6, 31);
    __m128i t9, t2;

    t3 = _mm_slli_epi32(t3, 1);
    t6 = _mm_slli_epi32(t6, 1);
    t9 = _mm_slli_si128(t7, 4);
    t8 = _mm_slli_si128(t8, 4);
    t7 = _mm_srli_si128(t7, 12);
    t8 = _mm_or_si128(t8, t7);
    t3 = _mm_or_si128(t3, t9);
    t6 = _mm_or_si128(t6, t8);
    t7 = _mm_xor_si128(_mm_xor_si128(_mm_slli_epi32(t3, 31), _mm_slli_epi32(t3, 30)),
                       _mm_slli_epi32(t3, 25));
    t8 = _mm_srli_si128(t7, 4);
    t3 = _mm_xor_si128(t3, _mm_slli_si128(t7, 12));
    t2 = _mm_xor_si128(_mm_xor_si128(_mm_srli_epi32(t3, 1), _mm_srli_epi32(t3, 2)),
                       _mm_xor_si128(_mm_srli_epi32(t3, 7), t8));
    return _mm_xor_si128(t6, _mm_xor_si128(t3, t2));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx,pclmul,ssse3")))
#endif
static void ghash16_vex(uint64_t *y_hi, uint64_t *y_lo,
                        const uint64_t h_pow_hi[16],
                        const uint64_t h_pow_lo[16], const uint8_t *data)
{
    const __m128i bswap =
        _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
    __m128i lo = _mm_setzero_si128();
    __m128i hi = _mm_setzero_si128();
    int i;

    {
        __m128i x =
            _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)data), bswap);
        ghash_prod_acc(_mm_xor_si128(y, x),
                       _mm_set_epi64x((long long)h_pow_hi[15],
                                      (long long)h_pow_lo[15]),
                       &lo, &hi);
    }
    for (i = 1; i < 16; i++) {
        __m128i x = _mm_shuffle_epi8(
            _mm_loadu_si128((const __m128i *)(data + (size_t)i * 16)), bswap);
        ghash_prod_acc(x,
                       _mm_set_epi64x((long long)h_pow_hi[15 - i],
                                      (long long)h_pow_lo[15 - i]),
                       &lo, &hi);
    }
    y = ghash_reduce(lo, hi);
    *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
    *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
}

/*
 * VAES-GCM：与 CTR 相同的 VAES-16 加密 + 上一窗 VEX-GHASH（lag-1）。
 * 加密路径与 cl_aes_vaes_ctr32_xor 一致。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx,vaes,pclmul,ssse3")))
#endif
size_t cl_aes_vaes_gcm_crypt(const AesCtx *ctx, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t len,
                             uint64_t *y_hi, uint64_t *y_lo,
                             const uint64_t h_pow_hi[16],
                             const uint64_t h_pow_lo[16], int encrypt)
{
    size_t off = 0;
    size_t n = len - (len % 256u);
    const uint8_t *prev = NULL;

    if (!cl_aes_vaes_gcm_available() || ctx == NULL || !aes_is_ni(ctx) || n == 0)
        return 0;

    while (off + 256u <= n) {
        vaes_ctr32_16(ctx, counter, in + off, out + off);
        _mm256_zeroupper();
        if (prev != NULL)
            ghash16_vex(y_hi, y_lo, h_pow_hi, h_pow_lo, prev);
        prev = encrypt ? (out + off) : (in + off);
        off += 256u;
    }
    if (prev != NULL) {
        _mm256_zeroupper();
        ghash16_vex(y_hi, y_lo, h_pow_hi, h_pow_lo, prev);
    }
    return off;
}

#else /* !x86_64 */

int cl_aes_vaes_available(void)
{
    return 0;
}

int cl_aes_vaes_gcm_available(void)
{
    return 0;
}

void cl_aes_vaes_ctr32_xor(const AesCtx *ctx, uint8_t counter[16],
                           const uint8_t *in, uint8_t *out, size_t nblocks)
{
    aes_ctr32_xor_blocks(ctx, counter, in, out, nblocks);
}

void cl_aes_vaes_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                         const uint8_t *in, uint8_t *out, size_t nblocks)
{
    aes_ctr_xor_blocks(ctx, counter, in, out, nblocks);
}

size_t cl_aes_vaes_gcm_crypt(const AesCtx *ctx, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t len,
                             uint64_t *y_hi, uint64_t *y_lo,
                             const uint64_t h_pow_hi[16],
                             const uint64_t h_pow_lo[16], int encrypt)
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
