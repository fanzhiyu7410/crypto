/*
 * AES-NI + PCLMUL：内联 CTR32 与 GHASH（单次约化聚合在 gcm_hw）。
 */
#include "symmetric/cipher_internal.h"
#include "symmetric/gcm_hw.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define CL_GCM_AESNI 1
#include <emmintrin.h>
#include <wmmintrin.h>
#endif

#if defined(CL_GCM_AESNI)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void gcm_aesni_ctr32_xor8(const AesCtx *ctx, uint8_t counter[16],
                                 const uint8_t *in, uint8_t *out)
{
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
    int rounds = ctx->rounds;
    uint32_t ctr = cl_load_be32(counter + 12);
    __m128i base = _mm_loadu_si128((const __m128i *)counter);
    __m128i s0, s1, s2, s3, s4, s5, s6, s7, k;
    uint8_t blk[128];
    int r, t;

    for (t = 0; t < 8; t++) {
        ctr++;
        _mm_storeu_si128((__m128i *)(blk + (size_t)t * 16u), base);
        cl_store_be32(blk + (size_t)t * 16u + 12, ctr);
    }
    cl_store_be32(counter + 12, ctr);

    s0 = _mm_loadu_si128((const __m128i *)(blk + 0));
    s1 = _mm_loadu_si128((const __m128i *)(blk + 16));
    s2 = _mm_loadu_si128((const __m128i *)(blk + 32));
    s3 = _mm_loadu_si128((const __m128i *)(blk + 48));
    s4 = _mm_loadu_si128((const __m128i *)(blk + 64));
    s5 = _mm_loadu_si128((const __m128i *)(blk + 80));
    s6 = _mm_loadu_si128((const __m128i *)(blk + 96));
    s7 = _mm_loadu_si128((const __m128i *)(blk + 112));

    k = rk[0];
    s0 = _mm_xor_si128(s0, k);
    s1 = _mm_xor_si128(s1, k);
    s2 = _mm_xor_si128(s2, k);
    s3 = _mm_xor_si128(s3, k);
    s4 = _mm_xor_si128(s4, k);
    s5 = _mm_xor_si128(s5, k);
    s6 = _mm_xor_si128(s6, k);
    s7 = _mm_xor_si128(s7, k);
    for (r = 1; r < rounds; r++) {
        k = rk[r];
        s0 = _mm_aesenc_si128(s0, k);
        s1 = _mm_aesenc_si128(s1, k);
        s2 = _mm_aesenc_si128(s2, k);
        s3 = _mm_aesenc_si128(s3, k);
        s4 = _mm_aesenc_si128(s4, k);
        s5 = _mm_aesenc_si128(s5, k);
        s6 = _mm_aesenc_si128(s6, k);
        s7 = _mm_aesenc_si128(s7, k);
    }
    k = rk[rounds];
    s0 = _mm_aesenclast_si128(s0, k);
    s1 = _mm_aesenclast_si128(s1, k);
    s2 = _mm_aesenclast_si128(s2, k);
    s3 = _mm_aesenclast_si128(s3, k);
    s4 = _mm_aesenclast_si128(s4, k);
    s5 = _mm_aesenclast_si128(s5, k);
    s6 = _mm_aesenclast_si128(s6, k);
    s7 = _mm_aesenclast_si128(s7, k);

    _mm_storeu_si128((__m128i *)(out + 0),
                     _mm_xor_si128(s0, _mm_loadu_si128((const __m128i *)(in + 0))));
    _mm_storeu_si128((__m128i *)(out + 16),
                     _mm_xor_si128(s1, _mm_loadu_si128((const __m128i *)(in + 16))));
    _mm_storeu_si128((__m128i *)(out + 32),
                     _mm_xor_si128(s2, _mm_loadu_si128((const __m128i *)(in + 32))));
    _mm_storeu_si128((__m128i *)(out + 48),
                     _mm_xor_si128(s3, _mm_loadu_si128((const __m128i *)(in + 48))));
    _mm_storeu_si128((__m128i *)(out + 64),
                     _mm_xor_si128(s4, _mm_loadu_si128((const __m128i *)(in + 64))));
    _mm_storeu_si128((__m128i *)(out + 80),
                     _mm_xor_si128(s5, _mm_loadu_si128((const __m128i *)(in + 80))));
    _mm_storeu_si128((__m128i *)(out + 96),
                     _mm_xor_si128(s6, _mm_loadu_si128((const __m128i *)(in + 96))));
    _mm_storeu_si128(
        (__m128i *)(out + 112),
        _mm_xor_si128(s7, _mm_loadu_si128((const __m128i *)(in + 112))));
    cl_secure_zero(blk, sizeof(blk));
}
#endif

size_t cl_gcm_aesni_crypt(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t len,
                          uint64_t *y_hi, uint64_t *y_lo,
                          const uint64_t h_pow_hi[8],
                          const uint64_t h_pow_lo[8], int encrypt)
{
    size_t off = 0;

#if !defined(CL_GCM_AESNI)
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
#else
    if (ctx == NULL || !aes_is_ni(ctx) || !cl_gcm_clmul_available())
        return 0;

    while (off + 128u <= len) {
        gcm_aesni_ctr32_xor8(ctx, counter, in + off, out + off);
        cl_gcm_clmul_update_blocks(y_hi, y_lo, h_pow_hi, h_pow_lo,
                                   encrypt ? (out + off) : (in + off), 8);
        off += 128u;
    }
    return off;
#endif
}
