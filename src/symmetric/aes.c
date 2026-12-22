#include "symmetric/cipher_internal.h"
#include "symmetric/aes_vaes.h"
#include "symmetric/aes_arm.h"
#include "common/common.h"
#include "common/cpu.h"
#include "common/mem.h"
#include "common/once.h"

#include <string.h>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define CL_AES_HW 1
#if defined(_MSC_VER)
#include <wmmintrin.h>
#include <emmintrin.h>
#else
#include <wmmintrin.h>
#include <emmintrin.h>
#endif
#endif

#if defined(__x86_64__) || defined(_M_X64)
#define CL_AESNI_CTR_ASM 1
#define CL_AESNI_ECB_CBC_ASM 1
void cl_aesni_ctr32_xor8(const uint8_t *rk, int rounds, uint8_t counter[16],
                         const uint8_t *in, uint8_t *out);
void cl_aesni_ctr_xor8(const uint8_t *rk, int rounds, uint8_t counter[16],
                       const uint8_t *in, uint8_t *out);
void cl_aesni_ctr32_xor_n(const uint8_t *rk, int rounds, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks);
void cl_aesni_ctr_xor_n(const uint8_t *rk, int rounds, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks);
void cl_aesni_ecb_encrypt8(const uint8_t *rk, int rounds, const uint8_t *in,
                           uint8_t *out);
void cl_aesni_ecb_decrypt8(const uint8_t *rk_dec, int rounds, const uint8_t *in,
                           uint8_t *out);
void cl_aesni_cbc_decrypt8(const uint8_t *rk_dec, int rounds, uint8_t iv[16],
                           const uint8_t *in, uint8_t *out);
#endif

static const uint8_t AES_SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t AES_INV_SBOX[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
    0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
    0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d,
    0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2,
    0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda,
    0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a,
    0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
    0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea,
    0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
    0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
    0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20,
    0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31,
    0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
    0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0,
    0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26,
    0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

CL_INLINE uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b));
}

static void aes_inv_sub_bytes(uint8_t s[16])
{
    int i;
    for (i = 0; i < 16; i++)
        s[i] = AES_INV_SBOX[s[i]];
}

static void aes_inv_shift_rows(uint8_t s[16])
{
    uint8_t t[16];
    int r, c;

    for (r = 0; r < 4; r++) {
        for (c = 0; c < 4; c++)
            t[r + 4 * ((c + r) % 4)] = s[r + 4 * c];
    }
    memcpy(s, t, 16);
}

static void aes_mix_columns(uint8_t s[16])
{
    int c;

    for (c = 0; c < 4; c++) {
        uint8_t *a = s + 4 * c;
        uint8_t t = (uint8_t)(a[0] ^ a[1] ^ a[2] ^ a[3]);
        uint8_t u = a[0];
        a[0] ^= t ^ xtime((uint8_t)(a[0] ^ a[1]));
        a[1] ^= t ^ xtime((uint8_t)(a[1] ^ a[2]));
        a[2] ^= t ^ xtime((uint8_t)(a[2] ^ a[3]));
        a[3] ^= t ^ xtime((uint8_t)(a[3] ^ u));
    }
}

static void aes_inv_mix_columns(uint8_t s[16])
{
    int c;

    for (c = 0; c < 4; c++) {
        uint8_t *a = s + 4 * c;
        uint8_t u = xtime(xtime((uint8_t)(a[0] ^ a[2])));
        uint8_t v = xtime(xtime((uint8_t)(a[1] ^ a[3])));
        a[0] ^= u;
        a[1] ^= v;
        a[2] ^= u;
        a[3] ^= v;
    }
    aes_mix_columns(s);
}

static void aes_add_round_key(uint8_t s[16], const uint8_t *rk)
{
    int i;
    for (i = 0; i < 16; i++)
        s[i] ^= rk[i];
}

/* 加密 T 表：合并 SubBytes∥ShiftRows∥MixColumns（小端列字） */
static uint32_t AES_TE0[256];
static uint32_t AES_TE1[256];
static uint32_t AES_TE2[256];
static uint32_t AES_TE3[256];
static ClOnce g_aes_te_once;

static void aes_init_te(void)
{
    int i;

    if (!cl_once_begin(&g_aes_te_once))
        return;
    for (i = 0; i < 256; i++) {
        uint8_t s = AES_SBOX[i];
        uint8_t s2 = xtime(s);
        uint8_t s3 = (uint8_t)(s2 ^ s);
        uint32_t t = (uint32_t)s2 | ((uint32_t)s << 8) |
                     ((uint32_t)s << 16) | ((uint32_t)s3 << 24);
        AES_TE0[i] = t;
        AES_TE1[i] = cl_rotl32(t, 8);
        AES_TE2[i] = cl_rotl32(t, 16);
        AES_TE3[i] = cl_rotl32(t, 24);
    }
    cl_once_end(&g_aes_te_once, 1);
}

static void aes_encrypt_block_te(const AesCtx *ctx, const uint8_t *in,
                                 uint8_t *out)
{
    uint32_t s0, s1, s2, s3;
    uint32_t t0, t1, t2, t3;
    const uint32_t *rk;
    int round;

    aes_init_te();
    rk = (const uint32_t *)(const void *)ctx->rk;

    s0 = cl_load_le32(in) ^ rk[0];
    s1 = cl_load_le32(in + 4) ^ rk[1];
    s2 = cl_load_le32(in + 8) ^ rk[2];
    s3 = cl_load_le32(in + 12) ^ rk[3];
    rk += 4;

    for (round = 1; round < ctx->rounds; round++) {
        t0 = AES_TE0[s0 & 0xff] ^ AES_TE1[(s1 >> 8) & 0xff] ^
             AES_TE2[(s2 >> 16) & 0xff] ^ AES_TE3[s3 >> 24] ^ rk[0];
        t1 = AES_TE0[s1 & 0xff] ^ AES_TE1[(s2 >> 8) & 0xff] ^
             AES_TE2[(s3 >> 16) & 0xff] ^ AES_TE3[s0 >> 24] ^ rk[1];
        t2 = AES_TE0[s2 & 0xff] ^ AES_TE1[(s3 >> 8) & 0xff] ^
             AES_TE2[(s0 >> 16) & 0xff] ^ AES_TE3[s1 >> 24] ^ rk[2];
        t3 = AES_TE0[s3 & 0xff] ^ AES_TE1[(s0 >> 8) & 0xff] ^
             AES_TE2[(s1 >> 16) & 0xff] ^ AES_TE3[s2 >> 24] ^ rk[3];
        s0 = t0;
        s1 = t1;
        s2 = t2;
        s3 = t3;
        rk += 4;
    }

    t0 = (((uint32_t)AES_SBOX[s0 & 0xff]) |
          ((uint32_t)AES_SBOX[(s1 >> 8) & 0xff] << 8) |
          ((uint32_t)AES_SBOX[(s2 >> 16) & 0xff] << 16) |
          ((uint32_t)AES_SBOX[s3 >> 24] << 24)) ^
         rk[0];
    t1 = (((uint32_t)AES_SBOX[s1 & 0xff]) |
          ((uint32_t)AES_SBOX[(s2 >> 8) & 0xff] << 8) |
          ((uint32_t)AES_SBOX[(s3 >> 16) & 0xff] << 16) |
          ((uint32_t)AES_SBOX[s0 >> 24] << 24)) ^
         rk[1];
    t2 = (((uint32_t)AES_SBOX[s2 & 0xff]) |
          ((uint32_t)AES_SBOX[(s3 >> 8) & 0xff] << 8) |
          ((uint32_t)AES_SBOX[(s0 >> 16) & 0xff] << 16) |
          ((uint32_t)AES_SBOX[s1 >> 24] << 24)) ^
         rk[2];
    t3 = (((uint32_t)AES_SBOX[s3 & 0xff]) |
          ((uint32_t)AES_SBOX[(s0 >> 8) & 0xff] << 8) |
          ((uint32_t)AES_SBOX[(s1 >> 16) & 0xff] << 16) |
          ((uint32_t)AES_SBOX[s2 >> 24] << 24)) ^
         rk[3];

    cl_store_le32(out, t0);
    cl_store_le32(out + 4, t1);
    cl_store_le32(out + 8, t2);
    cl_store_le32(out + 12, t3);
}

#if defined(CL_AES_HW)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_prepare_dec_keys(AesCtx *ctx)
{
    int r;

    memcpy(ctx->rk_dec, ctx->rk + 16 * ctx->rounds, 16);
    for (r = 1; r < ctx->rounds; r++) {
        __m128i k = _mm_loadu_si128(
            (const __m128i *)(ctx->rk + 16 * (ctx->rounds - r)));
        k = _mm_aesimc_si128(k);
        _mm_storeu_si128((__m128i *)(ctx->rk_dec + 16 * r), k);
    }
    memcpy(ctx->rk_dec + 16 * ctx->rounds, ctx->rk, 16);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_encrypt_block_ni(const AesCtx *ctx, const uint8_t *in,
                                 uint8_t *out)
{
    __m128i state = _mm_loadu_si128((const __m128i *)in);
    int r;

    state = _mm_xor_si128(state,
                          _mm_loadu_si128((const __m128i *)ctx->rk));
    for (r = 1; r < ctx->rounds; r++)
        state = _mm_aesenc_si128(
            state, _mm_loadu_si128((const __m128i *)(ctx->rk + 16 * r)));
    state = _mm_aesenclast_si128(
        state,
        _mm_loadu_si128((const __m128i *)(ctx->rk + 16 * ctx->rounds)));
    _mm_storeu_si128((__m128i *)out, state);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_decrypt_block_ni(const AesCtx *ctx, const uint8_t *in,
                                 uint8_t *out)
{
    __m128i state = _mm_loadu_si128((const __m128i *)in);
    int r;

    state = _mm_xor_si128(state,
                          _mm_loadu_si128((const __m128i *)ctx->rk_dec));
    for (r = 1; r < ctx->rounds; r++)
        state = _mm_aesdec_si128(
            state,
            _mm_loadu_si128((const __m128i *)(ctx->rk_dec + 16 * r)));
    state = _mm_aesdeclast_si128(
        state,
        _mm_loadu_si128((const __m128i *)(ctx->rk_dec + 16 * ctx->rounds)));
    _mm_storeu_si128((__m128i *)out, state);
}

/* 8 路并行 AES-NI，贴近 aesenc 吞吐上限（ECB/CTR/GCM） */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_encrypt_blocks_ni(const AesCtx *ctx, const uint8_t *in,
                                  uint8_t *out, size_t nblocks)
{
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
    int rounds = ctx->rounds;
    size_t i = 0;

#if defined(__x86_64__) || defined(_M_X64)
    if (nblocks >= 32u) {
        i = cl_aes_vaes_ecb_blocks(ctx, in, out, nblocks, 0);
        in += i * 16u;
        out += i * 16u;
    }
#endif
#if defined(CL_AESNI_ECB_CBC_ASM)
    while (i + 8u <= nblocks) {
        cl_aesni_ecb_encrypt8(ctx->rk, rounds, in, out);
        in += 128;
        out += 128;
        i += 8u;
    }
#endif
    while (i + 8u <= nblocks) {
        __m128i s0 = _mm_loadu_si128((const __m128i *)(in + 0));
        __m128i s1 = _mm_loadu_si128((const __m128i *)(in + 16));
        __m128i s2 = _mm_loadu_si128((const __m128i *)(in + 32));
        __m128i s3 = _mm_loadu_si128((const __m128i *)(in + 48));
        __m128i s4 = _mm_loadu_si128((const __m128i *)(in + 64));
        __m128i s5 = _mm_loadu_si128((const __m128i *)(in + 80));
        __m128i s6 = _mm_loadu_si128((const __m128i *)(in + 96));
        __m128i s7 = _mm_loadu_si128((const __m128i *)(in + 112));
        __m128i k = rk[0];
        int r;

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
        _mm_storeu_si128((__m128i *)(out + 0), s0);
        _mm_storeu_si128((__m128i *)(out + 16), s1);
        _mm_storeu_si128((__m128i *)(out + 32), s2);
        _mm_storeu_si128((__m128i *)(out + 48), s3);
        _mm_storeu_si128((__m128i *)(out + 64), s4);
        _mm_storeu_si128((__m128i *)(out + 80), s5);
        _mm_storeu_si128((__m128i *)(out + 96), s6);
        _mm_storeu_si128((__m128i *)(out + 112), s7);
        in += 128;
        out += 128;
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        __m128i s0 = _mm_loadu_si128((const __m128i *)(in + 0));
        __m128i s1 = _mm_loadu_si128((const __m128i *)(in + 16));
        __m128i s2 = _mm_loadu_si128((const __m128i *)(in + 32));
        __m128i s3 = _mm_loadu_si128((const __m128i *)(in + 48));
        __m128i k = rk[0];
        int r;

        s0 = _mm_xor_si128(s0, k);
        s1 = _mm_xor_si128(s1, k);
        s2 = _mm_xor_si128(s2, k);
        s3 = _mm_xor_si128(s3, k);
        for (r = 1; r < rounds; r++) {
            k = rk[r];
            s0 = _mm_aesenc_si128(s0, k);
            s1 = _mm_aesenc_si128(s1, k);
            s2 = _mm_aesenc_si128(s2, k);
            s3 = _mm_aesenc_si128(s3, k);
        }
        k = rk[rounds];
        s0 = _mm_aesenclast_si128(s0, k);
        s1 = _mm_aesenclast_si128(s1, k);
        s2 = _mm_aesenclast_si128(s2, k);
        s3 = _mm_aesenclast_si128(s3, k);
        _mm_storeu_si128((__m128i *)(out + 0), s0);
        _mm_storeu_si128((__m128i *)(out + 16), s1);
        _mm_storeu_si128((__m128i *)(out + 32), s2);
        _mm_storeu_si128((__m128i *)(out + 48), s3);
        in += 64;
        out += 64;
        i += 4u;
    }
    for (; i < nblocks; i++, in += 16, out += 16)
        aes_encrypt_block_ni(ctx, in, out);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_decrypt_blocks_ni(const AesCtx *ctx, const uint8_t *in,
                                  uint8_t *out, size_t nblocks)
{
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk_dec;
    int rounds = ctx->rounds;
    size_t i = 0;

#if defined(__x86_64__) || defined(_M_X64)
    if (nblocks >= 32u) {
        i = cl_aes_vaes_ecb_blocks(ctx, in, out, nblocks, 1);
        in += i * 16u;
        out += i * 16u;
    }
#endif
#if defined(CL_AESNI_ECB_CBC_ASM)
    while (i + 8u <= nblocks) {
        cl_aesni_ecb_decrypt8(ctx->rk_dec, rounds, in, out);
        in += 128;
        out += 128;
        i += 8u;
    }
#endif
    while (i + 8u <= nblocks) {
        __m128i s0 = _mm_loadu_si128((const __m128i *)(in + 0));
        __m128i s1 = _mm_loadu_si128((const __m128i *)(in + 16));
        __m128i s2 = _mm_loadu_si128((const __m128i *)(in + 32));
        __m128i s3 = _mm_loadu_si128((const __m128i *)(in + 48));
        __m128i s4 = _mm_loadu_si128((const __m128i *)(in + 64));
        __m128i s5 = _mm_loadu_si128((const __m128i *)(in + 80));
        __m128i s6 = _mm_loadu_si128((const __m128i *)(in + 96));
        __m128i s7 = _mm_loadu_si128((const __m128i *)(in + 112));
        __m128i k = rk[0];
        int r;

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
            s0 = _mm_aesdec_si128(s0, k);
            s1 = _mm_aesdec_si128(s1, k);
            s2 = _mm_aesdec_si128(s2, k);
            s3 = _mm_aesdec_si128(s3, k);
            s4 = _mm_aesdec_si128(s4, k);
            s5 = _mm_aesdec_si128(s5, k);
            s6 = _mm_aesdec_si128(s6, k);
            s7 = _mm_aesdec_si128(s7, k);
        }
        k = rk[rounds];
        s0 = _mm_aesdeclast_si128(s0, k);
        s1 = _mm_aesdeclast_si128(s1, k);
        s2 = _mm_aesdeclast_si128(s2, k);
        s3 = _mm_aesdeclast_si128(s3, k);
        s4 = _mm_aesdeclast_si128(s4, k);
        s5 = _mm_aesdeclast_si128(s5, k);
        s6 = _mm_aesdeclast_si128(s6, k);
        s7 = _mm_aesdeclast_si128(s7, k);
        _mm_storeu_si128((__m128i *)(out + 0), s0);
        _mm_storeu_si128((__m128i *)(out + 16), s1);
        _mm_storeu_si128((__m128i *)(out + 32), s2);
        _mm_storeu_si128((__m128i *)(out + 48), s3);
        _mm_storeu_si128((__m128i *)(out + 64), s4);
        _mm_storeu_si128((__m128i *)(out + 80), s5);
        _mm_storeu_si128((__m128i *)(out + 96), s6);
        _mm_storeu_si128((__m128i *)(out + 112), s7);
        in += 128;
        out += 128;
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        __m128i s0 = _mm_loadu_si128((const __m128i *)(in + 0));
        __m128i s1 = _mm_loadu_si128((const __m128i *)(in + 16));
        __m128i s2 = _mm_loadu_si128((const __m128i *)(in + 32));
        __m128i s3 = _mm_loadu_si128((const __m128i *)(in + 48));
        __m128i k = rk[0];
        int r;

        s0 = _mm_xor_si128(s0, k);
        s1 = _mm_xor_si128(s1, k);
        s2 = _mm_xor_si128(s2, k);
        s3 = _mm_xor_si128(s3, k);
        for (r = 1; r < rounds; r++) {
            k = rk[r];
            s0 = _mm_aesdec_si128(s0, k);
            s1 = _mm_aesdec_si128(s1, k);
            s2 = _mm_aesdec_si128(s2, k);
            s3 = _mm_aesdec_si128(s3, k);
        }
        k = rk[rounds];
        s0 = _mm_aesdeclast_si128(s0, k);
        s1 = _mm_aesdeclast_si128(s1, k);
        s2 = _mm_aesdeclast_si128(s2, k);
        s3 = _mm_aesdeclast_si128(s3, k);
        _mm_storeu_si128((__m128i *)(out + 0), s0);
        _mm_storeu_si128((__m128i *)(out + 16), s1);
        _mm_storeu_si128((__m128i *)(out + 32), s2);
        _mm_storeu_si128((__m128i *)(out + 48), s3);
        in += 64;
        out += 64;
        i += 4u;
    }
    for (; i < nblocks; i++, in += 16, out += 16)
        aes_decrypt_block_ni(ctx, in, out);
}
#endif /* CL_AES_HW */

int aes_is_ni(const AesCtx *ctx)
{
    return ctx != NULL && ctx->use_aesni;
}

int aes_is_arm(const AesCtx *ctx)
{
    return ctx != NULL && ctx->use_arm_aes;
}

static void aes_encrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out);
static void aes_decrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out);

#if defined(CL_AES_HW)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_ctr32_xor_ni(const AesCtx *ctx, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i = 0;

#if defined(__x86_64__) || defined(_M_X64)
    if (cl_aes_vaes_available() && nblocks >= 16u) {
        cl_aes_vaes_ctr32_xor(ctx, counter, in, out, nblocks);
        return;
    }
#endif
#if defined(CL_AESNI_CTR_ASM)
    if (nblocks >= 8u) {
        size_t nb = nblocks - (nblocks % 8u);
        cl_aesni_ctr32_xor_n(ctx->rk, ctx->rounds, counter, in, out, nb);
        in += nb * 16u;
        out += nb * 16u;
        i = nb;
    }
#endif
    {
        uint32_t ctr = cl_load_be32(counter + 12);
        for (; i < nblocks; i++, in += 16, out += 16) {
            uint8_t ks[16];
            size_t j;
            ctr++;
            cl_store_be32(counter + 12, ctr);
            aes_encrypt_block_ni(ctx, counter, ks);
            for (j = 0; j < 16; j++)
                out[j] = (uint8_t)(in[j] ^ ks[j]);
        }
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_ctr_xor_ni(const AesCtx *ctx, uint8_t counter[16],
                           const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i = 0;

#if defined(__x86_64__) || defined(_M_X64)
    if (cl_aes_vaes_ctr_available() && nblocks >= 16u) {
        cl_aes_vaes_ctr_xor(ctx, counter, in, out, nblocks);
        return;
    }
#endif
#if defined(CL_AESNI_CTR_ASM)
    if (nblocks >= 8u) {
        size_t nb = nblocks - (nblocks % 8u);
        cl_aesni_ctr_xor_n(ctx->rk, ctx->rounds, counter, in, out, nb);
        in += nb * 16u;
        out += nb * 16u;
        i = nb;
    }
#endif
    for (; i < nblocks; i++, in += 16, out += 16) {
        uint8_t ks[16];
        size_t j;
        aes_encrypt_block_ni(ctx, counter, ks);
        for (j = 16; j > 0; j--) {
            if (++counter[j - 1] != 0)
                break;
        }
        for (j = 0; j < 16; j++)
            out[j] = (uint8_t)(in[j] ^ ks[j]);
    }
}
#endif /* CL_AES_HW */

void aes_ctr32_xor_blocks(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i;

#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_ctr32_xor_ni(ctx, counter, in, out, nblocks);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_ctr32_xor(ctx, counter, in, out, nblocks);
        return;
    }
#endif
    for (i = 0; i < nblocks; i++, in += 16, out += 16) {
        uint8_t ks[16];
        uint32_t c = cl_load_be32(counter + 12) + 1u;
        size_t j;
        cl_store_be32(counter + 12, c);
        aes_encrypt_block(ctx, counter, ks);
        for (j = 0; j < 16; j++)
            out[j] = (uint8_t)(in[j] ^ ks[j]);
        cl_secure_zero(ks, sizeof(ks));
    }
}

#if defined(CL_AES_HW)
#if defined(__GNUC__) || defined(__clang__)
#define CBC_NI_TARGET __attribute__((target("aes")))
#define CBC_NI_INLINE __attribute__((target("aes"), always_inline)) static inline
#else
#define CBC_NI_TARGET
#define CBC_NI_INLINE static __forceinline
#endif

/*
 * CBC 加密只有一条串行链，速度完全由关键路径延迟决定。把“下一块明文 ^ rk0”
 * 并进 aesenclast 的末轮密钥，输出直接就是下一块的首轮状态，链上只剩
 * AESENC 本身；密文在旁路上再异或还原。
 */
CBC_NI_INLINE void aes_cbc_encrypt_ni_n(const uint8_t *rkp, int rounds,
                                        uint8_t iv[16], const uint8_t *in,
                                        uint8_t *out, size_t nblocks)
{
    __m128i k[15], x, m, first, last;
    int r;

    for (r = 0; r <= rounds; r++)
        k[r] = _mm_loadu_si128((const __m128i *)(const void *)(rkp + 16 * r));
    first = k[0];
    last = k[rounds];

    x = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(const void *)iv), first);
    x = _mm_xor_si128(x, _mm_loadu_si128((const __m128i *)(const void *)in));
    for (;;) {
        x = _mm_aesenc_si128(x, k[1]);
        x = _mm_aesenc_si128(x, k[2]);
        x = _mm_aesenc_si128(x, k[3]);
        x = _mm_aesenc_si128(x, k[4]);
        x = _mm_aesenc_si128(x, k[5]);
        x = _mm_aesenc_si128(x, k[6]);
        x = _mm_aesenc_si128(x, k[7]);
        x = _mm_aesenc_si128(x, k[8]);
        x = _mm_aesenc_si128(x, k[9]);
        if (rounds > 10) {
            x = _mm_aesenc_si128(x, k[10]);
            x = _mm_aesenc_si128(x, k[11]);
        }
        if (rounds > 12) {
            x = _mm_aesenc_si128(x, k[12]);
            x = _mm_aesenc_si128(x, k[13]);
        }
        if (--nblocks == 0)
            break;
        in += 16;
        m = _mm_xor_si128(first, _mm_loadu_si128((const __m128i *)(const void *)in));
        x = _mm_aesenclast_si128(x, _mm_xor_si128(last, m));
        _mm_storeu_si128((__m128i *)(void *)out, _mm_xor_si128(x, m));
        out += 16;
    }
    x = _mm_aesenclast_si128(x, last);
    _mm_storeu_si128((__m128i *)(void *)out, x);
    _mm_storeu_si128((__m128i *)(void *)iv, x);
}

CBC_NI_TARGET
static void aes_cbc_encrypt_ni(const AesCtx *ctx, uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t nblocks)
{
    if (nblocks == 0)
        return;
    if (ctx->rounds == 10)
        aes_cbc_encrypt_ni_n(ctx->rk, 10, iv, in, out, nblocks);
    else if (ctx->rounds == 12)
        aes_cbc_encrypt_ni_n(ctx->rk, 12, iv, in, out, nblocks);
    else
        aes_cbc_encrypt_ni_n(ctx->rk, 14, iv, in, out, nblocks);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("aes")))
#endif
static void aes_cbc_decrypt_ni(const AesCtx *ctx, uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i = 0;

#if defined(CL_AESNI_ECB_CBC_ASM)
    while (i + 8u <= nblocks) {
        cl_aesni_cbc_decrypt8(ctx->rk_dec, ctx->rounds, iv, in, out);
        in += 128;
        out += 128;
        i += 8u;
    }
#endif
    {
        __m128i chain = _mm_loadu_si128((const __m128i *)iv);
        for (; i < nblocks; i++, in += 16, out += 16) {
            __m128i ct = _mm_loadu_si128((const __m128i *)in);
            __m128i b = ct;
            const __m128i *rk = (const __m128i *)(const void *)ctx->rk_dec;
            int r;

            b = _mm_xor_si128(b, rk[0]);
            for (r = 1; r < ctx->rounds; r++)
                b = _mm_aesdec_si128(b, rk[r]);
            b = _mm_aesdeclast_si128(b, rk[ctx->rounds]);
            b = _mm_xor_si128(b, chain);
            _mm_storeu_si128((__m128i *)out, b);
            chain = ct;
        }
        _mm_storeu_si128((__m128i *)iv, chain);
    }
}
#endif /* CL_AES_HW */

void aes_cbc_encrypt_blocks(const AesCtx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i;

#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_cbc_encrypt_ni(ctx, iv, in, out, nblocks);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_cbc_encrypt(ctx, iv, in, out, nblocks);
        return;
    }
#endif
    for (i = 0; i < nblocks; i++, in += 16, out += 16) {
        size_t j;
        uint8_t tmp[16];

        for (j = 0; j < 16; j++)
            tmp[j] = (uint8_t)(in[j] ^ iv[j]);
        aes_encrypt_block(ctx, tmp, out);
        memcpy(iv, out, 16);
        cl_secure_zero(tmp, sizeof(tmp));
    }
}

void aes_cbc_decrypt_blocks(const AesCtx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i;

#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_cbc_decrypt_ni(ctx, iv, in, out, nblocks);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_cbc_decrypt(ctx, iv, in, out, nblocks);
        return;
    }
#endif
    for (i = 0; i < nblocks; i++, in += 16, out += 16) {
        uint8_t next[16];
        size_t j;

        memcpy(next, in, 16);
        aes_decrypt_block(ctx, in, out);
        for (j = 0; j < 16; j++)
            out[j] = (uint8_t)(out[j] ^ iv[j]);
        memcpy(iv, next, 16);
        cl_secure_zero(next, sizeof(next));
    }
}

void aes_ctr_xor_blocks(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i;

#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_ctr_xor_ni(ctx, counter, in, out, nblocks);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_ctr_xor(ctx, counter, in, out, nblocks);
        return;
    }
#endif
    for (i = 0; i < nblocks; i++, in += 16, out += 16) {
        uint8_t ks[16];
        size_t j;
        aes_encrypt_block(ctx, counter, ks);
        for (j = 16; j > 0; j--) {
            if (++counter[j - 1] != 0)
                break;
        }
        for (j = 0; j < 16; j++)
            out[j] = (uint8_t)(in[j] ^ ks[j]);
        cl_secure_zero(ks, sizeof(ks));
    }
}

void aes_set_key(AesCtx *ctx, const uint8_t *key, size_t key_len)
{
    uint8_t w[AES_MAX_ROUND_KEYS * 4];
    size_t nk = key_len / 4;
    size_t total = 4 * (nk + 7);
    size_t i;
    uint8_t rcon = 0x01;
    int j;

    memset(ctx, 0, sizeof(*ctx));
    memcpy(w, key, key_len);

    for (i = nk; i < total; i++) {
        uint8_t t[4];
        memcpy(t, w + 4 * (i - 1), 4);
        if (i % nk == 0) {
            uint8_t tmp = t[0];
            t[0] = AES_SBOX[t[1]];
            t[1] = AES_SBOX[t[2]];
            t[2] = AES_SBOX[t[3]];
            t[3] = AES_SBOX[tmp];
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if (nk > 6 && i % nk == 4) {
            for (j = 0; j < 4; j++)
                t[j] = AES_SBOX[t[j]];
        }
        for (j = 0; j < 4; j++)
            w[4 * i + j] = (uint8_t)(w[4 * (i - nk) + j] ^ t[j]);
    }

    memcpy(ctx->rk, w, total * 4);
    ctx->rounds = (int)nk + 6;
    ctx->use_aesni = 0;
    ctx->use_arm_aes = 0;
    cl_secure_zero(w, sizeof(w));

#if defined(CL_AES_HW)
    if (cl_cpu_features() & CL_CPU_AESNI) {
        aes_prepare_dec_keys(ctx);
        ctx->use_aesni = 1;
    }
#endif
#if defined(__aarch64__)
    if (cl_aes_arm_available())
        ctx->use_arm_aes = 1;
#endif
}

static void aes_encrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_encrypt_block_ni(ctx, in, out);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_encrypt_block(ctx, in, out);
        return;
    }
#endif
    aes_encrypt_block_te(ctx, in, out);
}

static void aes_encrypt_blocks(const AesCtx *ctx, const uint8_t *in,
                               uint8_t *out, size_t nblocks)
{
#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_encrypt_blocks_ni(ctx, in, out, nblocks);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_encrypt_blocks(ctx, in, out, nblocks);
        return;
    }
#endif
    {
        size_t i;
        for (i = 0; i < nblocks; i++)
            aes_encrypt_block_te(ctx, in + i * 16, out + i * 16);
    }
}

static void aes_decrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_decrypt_block_ni(ctx, in, out);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_decrypt_block(ctx, in, out);
        return;
    }
#endif
    {
        uint8_t s[16];
        int round;

        memcpy(s, in, 16);
        aes_add_round_key(s, ctx->rk + 16 * ctx->rounds);

        for (round = ctx->rounds - 1; round >= 1; round--) {
            aes_inv_shift_rows(s);
            aes_inv_sub_bytes(s);
            aes_add_round_key(s, ctx->rk + 16 * round);
            aes_inv_mix_columns(s);
        }

        aes_inv_shift_rows(s);
        aes_inv_sub_bytes(s);
        aes_add_round_key(s, ctx->rk);
        memcpy(out, s, 16);
        cl_secure_zero(s, sizeof(s));
    }
}

static void aes_decrypt_blocks(const AesCtx *ctx, const uint8_t *in,
                               uint8_t *out, size_t nblocks)
{
    size_t i;

#if defined(CL_AES_HW)
    if (ctx->use_aesni) {
        aes_decrypt_blocks_ni(ctx, in, out, nblocks);
        return;
    }
#endif
#if defined(__aarch64__)
    if (ctx->use_arm_aes) {
        cl_aes_arm_decrypt_blocks(ctx, in, out, nblocks);
        return;
    }
#endif
    for (i = 0; i < nblocks; i++)
        aes_decrypt_block(ctx, in + i * 16, out + i * 16);
}

static void aes_vt_encrypt(const void *ctx, const uint8_t *in, uint8_t *out)
{
    aes_encrypt_block((const AesCtx *)ctx, in, out);
}

static void aes_vt_decrypt(const void *ctx, const uint8_t *in, uint8_t *out)
{
    aes_decrypt_block((const AesCtx *)ctx, in, out);
}

static void aes_vt_encrypt_blocks(const void *ctx, const uint8_t *in,
                                  uint8_t *out, size_t nblocks)
{
    aes_encrypt_blocks((const AesCtx *)ctx, in, out, nblocks);
}

static void aes_vt_decrypt_blocks(const void *ctx, const uint8_t *in,
                                  uint8_t *out, size_t nblocks)
{
    aes_decrypt_blocks((const AesCtx *)ctx, in, out, nblocks);
}

const BlockCipherVTable aes_vtable = {
    AES_BLOCK_SIZE,
    aes_vt_encrypt,
    aes_vt_decrypt,
    aes_vt_encrypt_blocks,
    aes_vt_decrypt_blocks
};
