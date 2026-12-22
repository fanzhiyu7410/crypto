/*
 * AES VAES/AVX512 CTR + GCM 热路径（自研，C  intrinsic）。
 * 每 ZMM 并行 4 个 AES 块；每轮 4×ZMM = 16 块（256B）。
 */
#include "symmetric/aes_vaes.h"
#include "symmetric/gcm_hw.h"
#include "common/cpu.h"
#include "common/common.h"
#include "common/mem.h"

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

int cl_aes_vaes_ctr_available(void)
{
    return cl_aes_vaes_available() && (cl_cpu_features() & CL_CPU_AVX512BW);
}

/*
 * 轮主序：每把轮密钥只广播一次，再打到 4 个 ZMM（16 块）。
 * 块主序会把同一把密钥广播 4 次，并且打不满 VAES 流水。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline, target("avx512f,vaes")))
static inline
#elif defined(_MSC_VER)
static __forceinline
#else
static inline
#endif
void vaes_enc4_xor(const __m128i *rk, int nr, __m512i b0, __m512i b1,
                   __m512i b2, __m512i b3, const uint8_t *in, uint8_t *out)
{
    __m512i k = _mm512_broadcast_i32x4(rk[0]);
    int r;

    b0 = _mm512_xor_si512(b0, k);
    b1 = _mm512_xor_si512(b1, k);
    b2 = _mm512_xor_si512(b2, k);
    b3 = _mm512_xor_si512(b3, k);
    for (r = 1; r < nr; r++) {
        k = _mm512_broadcast_i32x4(rk[r]);
        b0 = _mm512_aesenc_epi128(b0, k);
        b1 = _mm512_aesenc_epi128(b1, k);
        b2 = _mm512_aesenc_epi128(b2, k);
        b3 = _mm512_aesenc_epi128(b3, k);
    }
    k = _mm512_broadcast_i32x4(rk[nr]);
    b0 = _mm512_aesenclast_epi128(b0, k);
    b1 = _mm512_aesenclast_epi128(b1, k);
    b2 = _mm512_aesenclast_epi128(b2, k);
    b3 = _mm512_aesenclast_epi128(b3, k);
    _mm512_storeu_si512((void *)out,
                        _mm512_xor_si512(b0, _mm512_loadu_si512((const void *)in)));
    _mm512_storeu_si512(
        (void *)(out + 64),
        _mm512_xor_si512(b1, _mm512_loadu_si512((const void *)(in + 64))));
    _mm512_storeu_si512(
        (void *)(out + 128),
        _mm512_xor_si512(b2, _mm512_loadu_si512((const void *)(in + 128))));
    _mm512_storeu_si512(
        (void *)(out + 192),
        _mm512_xor_si512(b3, _mm512_loadu_si512((const void *)(in + 192))));
}

/* 纯 CTR 热路径：8×ZMM（32 块）。寄存器够用时一把密钥打满 8 路。 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline, target("avx512f,vaes")))
static inline
#elif defined(_MSC_VER)
static __forceinline
#else
static inline
#endif
void vaes_enc8_xor(const __m128i *rk, int nr, __m512i b0, __m512i b1,
                   __m512i b2, __m512i b3, __m512i b4, __m512i b5, __m512i b6,
                   __m512i b7, const uint8_t *in, uint8_t *out)
{
    __m512i k = _mm512_broadcast_i32x4(rk[0]);
    int r;

    b0 = _mm512_xor_si512(b0, k);
    b1 = _mm512_xor_si512(b1, k);
    b2 = _mm512_xor_si512(b2, k);
    b3 = _mm512_xor_si512(b3, k);
    b4 = _mm512_xor_si512(b4, k);
    b5 = _mm512_xor_si512(b5, k);
    b6 = _mm512_xor_si512(b6, k);
    b7 = _mm512_xor_si512(b7, k);
    for (r = 1; r < nr; r++) {
        k = _mm512_broadcast_i32x4(rk[r]);
        b0 = _mm512_aesenc_epi128(b0, k);
        b1 = _mm512_aesenc_epi128(b1, k);
        b2 = _mm512_aesenc_epi128(b2, k);
        b3 = _mm512_aesenc_epi128(b3, k);
        b4 = _mm512_aesenc_epi128(b4, k);
        b5 = _mm512_aesenc_epi128(b5, k);
        b6 = _mm512_aesenc_epi128(b6, k);
        b7 = _mm512_aesenc_epi128(b7, k);
    }
    k = _mm512_broadcast_i32x4(rk[nr]);
    b0 = _mm512_aesenclast_epi128(b0, k);
    b1 = _mm512_aesenclast_epi128(b1, k);
    b2 = _mm512_aesenclast_epi128(b2, k);
    b3 = _mm512_aesenclast_epi128(b3, k);
    b4 = _mm512_aesenclast_epi128(b4, k);
    b5 = _mm512_aesenclast_epi128(b5, k);
    b6 = _mm512_aesenclast_epi128(b6, k);
    b7 = _mm512_aesenclast_epi128(b7, k);
    _mm512_storeu_si512((void *)out,
                        _mm512_xor_si512(b0, _mm512_loadu_si512((const void *)in)));
    _mm512_storeu_si512(
        (void *)(out + 64),
        _mm512_xor_si512(b1, _mm512_loadu_si512((const void *)(in + 64))));
    _mm512_storeu_si512(
        (void *)(out + 128),
        _mm512_xor_si512(b2, _mm512_loadu_si512((const void *)(in + 128))));
    _mm512_storeu_si512(
        (void *)(out + 192),
        _mm512_xor_si512(b3, _mm512_loadu_si512((const void *)(in + 192))));
    _mm512_storeu_si512(
        (void *)(out + 256),
        _mm512_xor_si512(b4, _mm512_loadu_si512((const void *)(in + 256))));
    _mm512_storeu_si512(
        (void *)(out + 320),
        _mm512_xor_si512(b5, _mm512_loadu_si512((const void *)(in + 320))));
    _mm512_storeu_si512(
        (void *)(out + 384),
        _mm512_xor_si512(b6, _mm512_loadu_si512((const void *)(in + 384))));
    _mm512_storeu_si512(
        (void *)(out + 448),
        _mm512_xor_si512(b7, _mm512_loadu_si512((const void *)(in + 448))));
}

/*
 * ECB 32 块：8×ZMM 轮主序，每轮只广播一次轮密钥。
 * dec 以常量传入，内联后加解密各自只保留一条 AES 指令链。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline, target("avx512f,vaes")))
static inline
#elif defined(_MSC_VER)
static __forceinline
#else
static inline
#endif
void vaes_ecb32(const __m128i *rk, int nr, const uint8_t *in, uint8_t *out,
                const int dec)
{
    __m512i z[8];
    __m512i k;
    int r, i;

    for (i = 0; i < 8; i++)
        z[i] = _mm512_loadu_si512((const void *)(in + (size_t)i * 64u));
    k = _mm512_broadcast_i32x4(rk[0]);
    for (i = 0; i < 8; i++)
        z[i] = _mm512_xor_si512(z[i], k);

    for (r = 1; r < nr; r++) {
        k = _mm512_broadcast_i32x4(rk[r]);
        if (dec) {
            for (i = 0; i < 8; i++)
                z[i] = _mm512_aesdec_epi128(z[i], k);
        } else {
            for (i = 0; i < 8; i++)
                z[i] = _mm512_aesenc_epi128(z[i], k);
        }
    }
    k = _mm512_broadcast_i32x4(rk[nr]);
    if (dec) {
        for (i = 0; i < 8; i++)
            z[i] = _mm512_aesdeclast_epi128(z[i], k);
    } else {
        for (i = 0; i < 8; i++)
            z[i] = _mm512_aesenclast_epi128(z[i], k);
    }
    for (i = 0; i < 8; i++)
        _mm512_storeu_si512((void *)(out + (size_t)i * 64u), z[i]);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,vaes")))
#endif
size_t cl_aes_vaes_ecb_blocks(const AesCtx *ctx, const uint8_t *in,
                              uint8_t *out, size_t nblocks, int decrypt)
{
    const __m128i *rk;
    size_t i = 0;

    if (!cl_aes_vaes_available() || ctx == NULL || !aes_is_ni(ctx))
        return 0;
    rk = (const __m128i *)(const void *)(decrypt ? ctx->rk_dec : ctx->rk);
    while (i + 32u <= nblocks) {
        vaes_ecb32(rk, ctx->rounds, in, out, decrypt ? 1 : 0);
        in += 512;
        out += 512;
        i += 32u;
    }
    return i;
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

/*
 * 大端计数器的最低字节在小端 dword 的最高字节。
 * 低字节 +step 不回绕时，vpaddd +0x01000000 就是 BE+1，计数器留在 ZMM。
 * 回绕则走 make_ctr32_4 的 bswap 路径，进位才能进到更高字节。
 * 内存中的 counter 是上一块已用值；本函数生成 +1..+16，并写回 +16。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline, target("avx512f")))
static inline
#elif defined(_MSC_VER)
static __forceinline
#else
static inline
#endif
void ctr32_prepare4(uint8_t counter[16], __m512i *z0, __m512i *z1, __m512i *z2,
                    __m512i *z3)
{
    if ((unsigned)counter[15] + 16u <= 255u) {
        const __m512i inc4 = _mm512_set4_epi32(0x04000000, 0, 0, 0);
        const __m512i inc1234 = _mm512_set_epi32(
            0x04000000, 0, 0, 0, 0x03000000, 0, 0, 0, 0x02000000, 0, 0, 0,
            0x01000000, 0, 0, 0);
        __m512i base = _mm512_broadcast_i32x4(
            _mm_loadu_si128((const __m128i *)counter));

        *z0 = _mm512_add_epi32(base, inc1234);
        *z1 = _mm512_add_epi32(*z0, inc4);
        *z2 = _mm512_add_epi32(*z1, inc4);
        *z3 = _mm512_add_epi32(*z2, inc4);
        _mm_storeu_si128((__m128i *)counter, _mm512_extracti32x4_epi32(*z3, 3));
    } else {
        uint32_t ctr = cl_load_be32(counter + 12);

        *z0 = make_ctr32_4(counter, ctr + 1u);
        *z1 = make_ctr32_4(counter, ctr + 5u);
        *z2 = make_ctr32_4(counter, ctr + 9u);
        *z3 = make_ctr32_4(counter, ctr + 13u);
        cl_store_be32(counter + 12, ctr + 16u);
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,vaes")))
#endif
static void vaes_ctr32_16(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out)
{
    __m512i b0, b1, b2, b3;

    ctr32_prepare4(counter, &b0, &b1, &b2, &b3);
    vaes_enc4_xor((const __m128i *)(const void *)ctx->rk, ctx->rounds, b0, b1,
                  b2, b3, in, out);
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

/*
 * 全 128 位 CTR：一次向量加法产生 16 个计数器，取代 16 次串行 +1。
 * 128-bit lane 内逐字节反转 -> 小端计数，加偏移（低位进位到高位），
 * 再反转回大端，直接作为 VAES 的计数器。语义与逐块 ++ 完全一致。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512bw")))
#endif
static __m512i ctr128_rev_lanes(__m512i v)
{
    static const uint8_t rev_bytes[64] = {
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
        31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16,
        47, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32,
        63, 62, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50, 49, 48};
    const __m512i rev = _mm512_loadu_si512((const void *)rev_bytes);

    return _mm512_shuffle_epi8(v, rev);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512bw")))
#endif
static __m512i ctr128_be_group(__m512i base_le, uint32_t first)
{
    const __m512i sign = _mm512_set1_epi64((long long)0x8000000000000000ULL);
    const __m512i one = _mm512_set1_epi64(1);
    __m512i off = _mm512_set_epi64(0, (long long)(first + 3),
                                   0, (long long)(first + 2),
                                   0, (long long)(first + 1),
                                   0, (long long)first);
    __m512i sum = _mm512_add_epi64(base_le, off);
    /* 无符号 sum < off 表示低 64 位进位；偶数 lane -> 奇数 lane。 */
    __mmask8 carry = _mm512_cmplt_epi64_mask(_mm512_xor_si512(sum, sign),
                                              _mm512_xor_si512(off, sign));

    sum = _mm512_mask_add_epi64(sum, (__mmask8)((carry << 1) & 0xaau),
                                 sum, one);
    return ctr128_rev_lanes(sum);
}

/* 每 256B 只需一次：把末块计数器再 +1，得到下一段的基准值。 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("ssse3")))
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
__attribute__((target("avx512f,avx512bw,vaes,aes,ssse3")))
#endif
void cl_aes_vaes_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                         const uint8_t *in, uint8_t *out, size_t nblocks)
{
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
    /* 全宽 CTR：counter 本身就是下一块。+0..+3 / 每组再 +4。 */
    const __m512i inc0123 = _mm512_set_epi32(
        0x03000000, 0, 0, 0, 0x02000000, 0, 0, 0, 0x01000000, 0, 0, 0, 0, 0, 0,
        0);
    const __m512i inc4 = _mm512_set4_epi32(0x04000000, 0, 0, 0);
    const __m512i inc16 = _mm512_set4_epi32(0x10000000, 0, 0, 0);
    const __m512i inc32 = _mm512_set4_epi32(0x20000000, 0, 0, 0);
    size_t i = 0;
    unsigned lobe = counter[15];
    __m512i base =
        _mm512_broadcast_i32x4(_mm_loadu_si128((const __m128i *)counter));
    int nr = ctx->rounds;

    /* 低字节 +32 不回绕：vpaddd 出 8 个 ZMM，轮主序加密。 */
    while (i + 32u <= nblocks && lobe + 32u <= 255u) {
        __m512i b0 = _mm512_add_epi32(base, inc0123);
        __m512i b1 = _mm512_add_epi32(b0, inc4);
        __m512i b2 = _mm512_add_epi32(b1, inc4);
        __m512i b3 = _mm512_add_epi32(b2, inc4);
        __m512i b4 = _mm512_add_epi32(b3, inc4);
        __m512i b5 = _mm512_add_epi32(b4, inc4);
        __m512i b6 = _mm512_add_epi32(b5, inc4);
        __m512i b7 = _mm512_add_epi32(b6, inc4);
        const uint8_t *pin = in + i * 16u;
        uint8_t *pout = out + i * 16u;

        vaes_enc8_xor(rk, nr, b0, b1, b2, b3, b4, b5, b6, b7, pin, pout);
        base = _mm512_add_epi32(base, inc32);
        _mm_storeu_si128((__m128i *)counter, _mm512_castsi512_si128(base));
        lobe += 32u;
        i += 32u;
    }
    while (i + 16u <= nblocks) {
        const uint8_t *pin = in + i * 16u;
        uint8_t *pout = out + i * 16u;

        if (lobe + 16u <= 255u) {
            __m512i b0 = _mm512_add_epi32(base, inc0123);
            __m512i b1 = _mm512_add_epi32(b0, inc4);
            __m512i b2 = _mm512_add_epi32(b1, inc4);
            __m512i b3 = _mm512_add_epi32(b2, inc4);

            vaes_enc4_xor(rk, nr, b0, b1, b2, b3, pin, pout);
            base = _mm512_add_epi32(base, inc16);
            _mm_storeu_si128((__m128i *)counter, _mm512_castsi512_si128(base));
            lobe += 16u;
        } else {
            /* 低字节回绕：整 lane 字节翻转后做 128 位加法。 */
            __m512i base_le = ctr128_rev_lanes(base);
            __m512i b0 = ctr128_be_group(base_le, 0u);
            __m512i b1 = ctr128_be_group(base_le, 4u);
            __m512i b2 = ctr128_be_group(base_le, 8u);
            __m512i b3 = ctr128_be_group(base_le, 12u);
            __m128i ctr_next;

            vaes_enc4_xor(rk, nr, b0, b1, b2, b3, pin, pout);
            ctr_next = _mm512_extracti32x4_epi32(b3, 3);
            ctr128_inc_be(&ctr_next);
            _mm_storeu_si128((__m128i *)counter, ctr_next);
            base = _mm512_broadcast_i32x4(ctr_next);
            lobe = counter[15];
        }
        i += 16u;
    }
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

/* 需要 VPCLMUL；只有 VAES 而无 VPCLMUL 的组合走 AES-NI 路径 */
int cl_aes_vaes_gcm_available(void)
{
    uint32_t f = cl_cpu_features();
    return cl_aes_vaes_ctr_available() && (f & CL_CPU_PCLMUL) != 0 &&
           (f & CL_CPU_VPCLMUL) != 0;
}

/*
 * GHASH 内核。
 *
 * 操作数在整块字节翻转域，H 的各次幂预先乘 x（twist），这样 256 位乘积
 * 不用再左移一位，约化只剩两次 vpclmulqdq（乘 0xc2<<56）。
 * 乘法用 schoolbook：Karatsuba 省下的一次 vpclmul 要拿 p5 上的 shuffle 换，
 * 不划算；schoolbook 的三次累加正好合成 vpternlogq。
 */
#define VGCM_TARGET                                                            \
    "avx512f,avx512vl,avx512bw,avx512dq,vaes,vpclmulqdq,pclmul,aes,ssse3"

#if defined(__GNUC__) || defined(__clang__)
#define VGCM_FN __attribute__((target(VGCM_TARGET)))
#define VGCM_INLINE                                                            \
    __attribute__((always_inline, target(VGCM_TARGET))) static inline
#elif defined(_MSC_VER)
#define VGCM_FN
#define VGCM_INLINE static __forceinline
#else
#define VGCM_FN
#define VGCM_INLINE static inline
#endif

/* H^top..H^(top-3)，已乘 x；lane0 是最高次幂 */
VGCM_INLINE __m512i vgcm_load_h4(const uint64_t *ph, const uint64_t *pl,
                                 int top)
{
    const __m512i idx = _mm512_set_epi64(8, 0, 9, 1, 10, 2, 11, 3);
    const __m512i poly = _mm512_set4_epi32((int)0xc2000000u, 0, 0, 0);
    __m512i lo = _mm512_castsi256_si512(
        _mm256_loadu_si256((const __m256i *)(const void *)(pl + top - 3)));
    __m512i hi = _mm512_castsi256_si512(
        _mm256_loadu_si256((const __m256i *)(const void *)(ph + top - 3)));
    __m512i v = _mm512_permutex2var_epi64(lo, idx, hi);
    __m512i c = _mm512_srai_epi32(_mm512_shuffle_epi32(v, 0xff), 31);

    v = _mm512_or_si512(
        _mm512_slli_epi64(v, 1),
        _mm512_shuffle_epi32(_mm512_srli_epi64(v, 63), 0x4e));
    return _mm512_ternarylogic_epi64(v, c, poly, 0x78); /* v ^ (c & poly) */
}

/* 四个 lane 各自约化后再横向异或 */
VGCM_INLINE __m128i vgcm_reduce(__m512i lo, __m512i mi, __m512i hi)
{
    const __m512i poly = _mm512_broadcast_i32x4(
        _mm_set_epi64x((long long)0xc200000000000000ULL, 1));
    __m512i t;
    __m256i y;

    t = _mm512_clmulepi64_epi128(poly, lo, 0x01);
    mi = _mm512_ternarylogic_epi64(mi, t, _mm512_shuffle_epi32(lo, 0x4e), 0x96);
    t = _mm512_clmulepi64_epi128(poly, mi, 0x01);
    hi = _mm512_ternarylogic_epi64(hi, t, _mm512_shuffle_epi32(mi, 0x4e), 0x96);
    y = _mm256_xor_si256(_mm512_castsi512_si256(hi),
                         _mm512_extracti64x4_epi64(hi, 1));
    return _mm_xor_si128(_mm256_castsi256_si128(y),
                         _mm256_extracti128_si256(y, 1));
}

/* 第 g 组 4 块；first 时把 Y 并进第一块 */
#define VGCM_HASH(g)                                                           \
    do {                                                                       \
        __m512i x_ = _mm512_shuffle_epi8(                                      \
            _mm512_loadu_si512((const void *)(hsrc + (g) * 64)), bswap);       \
        __m512i h_ = _mm512_load_si512((const void *)(hv + (g)));              \
        if ((g) == 0)                                                          \
            x_ = _mm512_xor_si512(x_, _mm512_zextsi128_si512(y));              \
        lo = _mm512_xor_si512(lo, _mm512_clmulepi64_epi128(x_, h_, 0x00));     \
        hi = _mm512_xor_si512(hi, _mm512_clmulepi64_epi128(x_, h_, 0x11));     \
        mi = _mm512_ternarylogic_epi64(                                        \
            mi, _mm512_clmulepi64_epi128(x_, h_, 0x01),                        \
            _mm512_clmulepi64_epi128(x_, h_, 0x10), 0x96);                     \
    } while (0)

#define VGCM_ROUND(r)                                                          \
    do {                                                                       \
        __m512i k_ = _mm512_broadcast_i32x4(rk[r]);                            \
        b0 = _mm512_aesenc_epi128(b0, k_);                                     \
        b1 = _mm512_aesenc_epi128(b1, k_);                                     \
        b2 = _mm512_aesenc_epi128(b2, k_);                                     \
        b3 = _mm512_aesenc_epi128(b3, k_);                                     \
        b4 = _mm512_aesenc_epi128(b4, k_);                                     \
        b5 = _mm512_aesenc_epi128(b5, k_);                                     \
        b6 = _mm512_aesenc_epi128(b6, k_);                                     \
        b7 = _mm512_aesenc_epi128(b7, k_);                                     \
    } while (0)

#if defined(__GNUC__) || defined(__clang__)
#define VGCM_PREFETCH(i)                                                       \
    do {                                                                       \
        __builtin_prefetch(in + 4096 + (i) * 64, 0, 3);                        \
        __builtin_prefetch(out + 4096 + (i) * 64, 1, 3);                       \
    } while (0)
#else
#define VGCM_PREFETCH(i)                                                       \
    _mm_prefetch((const char *)in + 4096 + (i) * 64, _MM_HINT_T0)
#endif

/* 末轮密钥先与明文异或，省掉 aesenclast 之后的一次 xor */
#define VGCM_LAST(i, b)                                                        \
    b = _mm512_aesenclast_epi128(                                              \
        b, _mm512_xor_si512(                                                   \
               kl, _mm512_loadu_si512((const void *)(in + (i) * 64))))

/* n 是 128 的倍数；hv 依次为 H^(4*ng)..H^1 */
VGCM_FN static __m128i vgcm_ghash(__m128i y, const __m512i *hv, int ng,
                                  const uint8_t *hsrc)
{
    const __m512i bswap = _mm512_broadcast_i32x4(
        _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
    __m512i lo = _mm512_setzero_si512();
    __m512i mi = _mm512_setzero_si512();
    __m512i hi = _mm512_setzero_si512();
    int g;

    for (g = 0; g < ng; g++)
        VGCM_HASH(g);
    return vgcm_reduce(lo, mi, hi);
}

/*
 * 512B 窗主循环：8×ZMM AES 与 8 组 GHASH 逐轮交织。
 * 加密时哈希上一窗密文（首窗无），解密时哈希本窗密文；解密的读取都在
 * 写出之前，因此 in == out 安全。
 */
VGCM_FN static __m128i vgcm_bulk(const __m128i *rk, int nr,
                                 uint8_t counter[16], const uint8_t *in,
                                 uint8_t *out, size_t nwin, __m128i y,
                                 const __m512i *hv, int encrypt)
{
    const __m512i bswap = _mm512_broadcast_i32x4(
        _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
    const __m512i inc4 = _mm512_set4_epi32(0x04000000, 0, 0, 0);
    const __m512i inc4le = _mm512_set4_epi32(0, 0, 0, 4);
    const __m512i k0 = _mm512_broadcast_i32x4(rk[0]);
    const __m512i kl = _mm512_broadcast_i32x4(rk[nr]);
    const uint8_t *hsrc = encrypt ? NULL : in;
    /* 小端计数器（整块翻转），指向下一窗的前 4 块 */
    __m512i ctr = _mm512_add_epi32(
        _mm512_shuffle_epi8(_mm512_broadcast_i32x4(_mm_loadu_si128(
                                (const __m128i *)(const void *)counter)),
                            bswap),
        _mm512_set_epi32(0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 1));
    uint32_t low = counter[15];

    while (nwin-- > 0) {
        __m512i b0, b1, b2, b3, b4, b5, b6, b7;
        __m512i lo = _mm512_setzero_si512();
        __m512i mi = _mm512_setzero_si512();
        __m512i hi = _mm512_setzero_si512();

        b0 = _mm512_shuffle_epi8(ctr, bswap);
        if (low + 32u <= 255u) {
            /* 低字节不回绕：大端域直接加，省 7 次 shuffle */
            b1 = _mm512_add_epi32(b0, inc4);
            b2 = _mm512_add_epi32(b1, inc4);
            b3 = _mm512_add_epi32(b2, inc4);
            b4 = _mm512_add_epi32(b3, inc4);
            b5 = _mm512_add_epi32(b4, inc4);
            b6 = _mm512_add_epi32(b5, inc4);
            b7 = _mm512_add_epi32(b6, inc4);
        } else {
            __m512i c = ctr;
            c = _mm512_add_epi32(c, inc4le);
            b1 = _mm512_shuffle_epi8(c, bswap);
            c = _mm512_add_epi32(c, inc4le);
            b2 = _mm512_shuffle_epi8(c, bswap);
            c = _mm512_add_epi32(c, inc4le);
            b3 = _mm512_shuffle_epi8(c, bswap);
            c = _mm512_add_epi32(c, inc4le);
            b4 = _mm512_shuffle_epi8(c, bswap);
            c = _mm512_add_epi32(c, inc4le);
            b5 = _mm512_shuffle_epi8(c, bswap);
            c = _mm512_add_epi32(c, inc4le);
            b6 = _mm512_shuffle_epi8(c, bswap);
            c = _mm512_add_epi32(c, inc4le);
            b7 = _mm512_shuffle_epi8(c, bswap);
        }
        low = (low + 32u) & 255u;
        /* 超出 L2 的缓冲：硬件预取在页边界断流，读写各提前 4KB */
        if (nwin >= 8u) {
            VGCM_PREFETCH(0);
            VGCM_PREFETCH(1);
            VGCM_PREFETCH(2);
            VGCM_PREFETCH(3);
            VGCM_PREFETCH(4);
            VGCM_PREFETCH(5);
            VGCM_PREFETCH(6);
            VGCM_PREFETCH(7);
        }
        ctr = _mm512_add_epi32(ctr, _mm512_set4_epi32(0, 0, 0, 32));

        b0 = _mm512_xor_si512(b0, k0);
        b1 = _mm512_xor_si512(b1, k0);
        b2 = _mm512_xor_si512(b2, k0);
        b3 = _mm512_xor_si512(b3, k0);
        b4 = _mm512_xor_si512(b4, k0);
        b5 = _mm512_xor_si512(b5, k0);
        b6 = _mm512_xor_si512(b6, k0);
        b7 = _mm512_xor_si512(b7, k0);

        if (hsrc != NULL) {
            VGCM_ROUND(1);
            VGCM_HASH(0);
            VGCM_ROUND(2);
            VGCM_HASH(1);
            VGCM_ROUND(3);
            VGCM_HASH(2);
            VGCM_ROUND(4);
            VGCM_HASH(3);
            VGCM_ROUND(5);
            VGCM_HASH(4);
            VGCM_ROUND(6);
            VGCM_HASH(5);
            VGCM_ROUND(7);
            VGCM_HASH(6);
            VGCM_ROUND(8);
            VGCM_HASH(7);
            VGCM_ROUND(9);
            y = vgcm_reduce(lo, mi, hi);
        } else {
            VGCM_ROUND(1);
            VGCM_ROUND(2);
            VGCM_ROUND(3);
            VGCM_ROUND(4);
            VGCM_ROUND(5);
            VGCM_ROUND(6);
            VGCM_ROUND(7);
            VGCM_ROUND(8);
            VGCM_ROUND(9);
        }
        if (nr > 10) {
            VGCM_ROUND(10);
            VGCM_ROUND(11);
            if (nr > 12) {
                VGCM_ROUND(12);
                VGCM_ROUND(13);
            }
        }
        VGCM_LAST(0, b0);
        VGCM_LAST(1, b1);
        VGCM_LAST(2, b2);
        VGCM_LAST(3, b3);
        VGCM_LAST(4, b4);
        VGCM_LAST(5, b5);
        VGCM_LAST(6, b6);
        VGCM_LAST(7, b7);
        _mm512_storeu_si512((void *)out, b0);
        _mm512_storeu_si512((void *)(out + 64), b1);
        _mm512_storeu_si512((void *)(out + 128), b2);
        _mm512_storeu_si512((void *)(out + 192), b3);
        _mm512_storeu_si512((void *)(out + 256), b4);
        _mm512_storeu_si512((void *)(out + 320), b5);
        _mm512_storeu_si512((void *)(out + 384), b6);
        _mm512_storeu_si512((void *)(out + 448), b7);

        in += 512;
        hsrc = encrypt ? out : in;
        out += 512;
    }
    /* ctr 指向“下一窗首块”，内存约定是“上次已用” */
    {
        __m128i c = _mm_sub_epi32(_mm512_castsi512_si128(ctr),
                                  _mm_set_epi32(0, 0, 0, 1));
        _mm_storeu_si128((__m128i *)(void *)counter,
                         _mm_shuffle_epi8(c, _mm512_castsi512_si128(bswap)));
    }
    if (encrypt)
        y = vgcm_ghash(y, hv, 8, hsrc);
    return y;
}

VGCM_FN
size_t cl_aes_vaes_gcm_crypt(const AesCtx *ctx, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t len,
                             uint64_t *y_hi, uint64_t *y_lo,
                             const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                             const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                             int encrypt)
{
    const __m128i *rk;
    __m512i hv[8];
    size_t n = len - (len % 256u);
    size_t off;
    __m128i y;
    int g;

    if (!cl_aes_vaes_gcm_available() || ctx == NULL || !aes_is_ni(ctx) ||
        n == 0)
        return 0;

    rk = (const __m128i *)(const void *)ctx->rk;
    y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
    for (g = n >= 512u ? 0 : 4; g < 8; g++)
        hv[g] = vgcm_load_h4(h_pow_hi, h_pow_lo, 31 - 4 * g);

    off = n - (n % 512u);
    if (off > 0)
        y = vgcm_bulk(rk, ctx->rounds, counter, in, out, off / 512u, y, hv,
                      encrypt);
    if (off < n) {
        if (!encrypt)
            y = vgcm_ghash(y, hv + 4, 4, in + off);
        vaes_ctr32_16(ctx, counter, in + off, out + off);
        if (encrypt)
            y = vgcm_ghash(y, hv + 4, 4, out + off);
        off = n;
    }
    *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
    *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
    cl_secure_zero(hv, sizeof(hv));
    return off;
}

#else /* !x86_64 */

int cl_aes_vaes_available(void)
{
    return 0;
}

int cl_aes_vaes_ctr_available(void)
{
    return 0;
}

int cl_aes_vaes_gcm_available(void)
{
    return 0;
}

size_t cl_aes_vaes_ecb_blocks(const AesCtx *ctx, const uint8_t *in,
                              uint8_t *out, size_t nblocks, int decrypt)
{
    (void)ctx;
    (void)in;
    (void)out;
    (void)nblocks;
    (void)decrypt;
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
