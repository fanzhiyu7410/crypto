/*
 * AES VAES/AVX512 CTR + GCM 热路径（自研，C  intrinsic）。
 * 每 ZMM 并行 4 个 AES 块；每轮 4×ZMM = 16 块（256B）。
 */
#include "symmetric/aes_vaes.h"
#include "symmetric/gcm_hw.h"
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

int cl_aes_vaes_gcm_available(void)
{
    uint32_t f = cl_cpu_features();
    return cl_aes_vaes_available() && (f & CL_CPU_PCLMUL) != 0;
}

static int vaes_gcm_has_vpclmul(void)
{
    return (cl_cpu_features() & CL_CPU_VPCLMUL) != 0;
}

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
__attribute__((always_inline, target("avx512f,avx512vl")))
static inline
#elif defined(_MSC_VER)
static __forceinline
#else
static inline
#endif
__m128i zmm_hsum_xor(__m512i x)
{
    __m256i a = _mm512_extracti64x4_epi64(x, 0);
    __m256i b = _mm512_extracti64x4_epi64(x, 1);
    __m256i y = _mm256_xor_si256(a, b);
    return _mm_xor_si128(_mm256_castsi256_si128(y),
                         _mm256_extracti128_si256(y, 1));
}

/*
 * Karatsuba：3×vpclmulqdq 得到 lo/hi/中项积 k。
 * k = (xl^xh)(hl^hh) = lo ^ hi ^ cross，故 cross = k ^ lo ^ hi；
 * 这里只累加 k，窗末约化前再统一 XOR 回 lo/hi（GF(2) 线性）。
 * xp = x 的两个 64 位半子异或后复制到两半，hp 由调用方按 H 预计算。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline, target("avx512f,avx512vl,vpclmulqdq")))
static inline
#elif defined(_MSC_VER)
static __forceinline
#else
static inline
#endif
void ghash4_vpclmul_acc(__m512i x, __m512i h, __m512i hp, __m512i *lo,
                        __m512i *mi, __m512i *hi)
{
    __m512i xp = _mm512_xor_si512(x, _mm512_shuffle_epi32(x, 0x4e));
    __m512i t0 = _mm512_clmulepi64_epi128(x, h, 0x00);
    __m512i t1 = _mm512_clmulepi64_epi128(x, h, 0x11);
    __m512i t2 = _mm512_clmulepi64_epi128(xp, hp, 0x00);

    *lo = _mm512_xor_si512(*lo, t0);
    *hi = _mm512_xor_si512(*hi, t1);
    *mi = _mm512_xor_si512(*mi, t2);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((always_inline, target("avx512f,avx512vl,ssse3")))
static inline
#elif defined(_MSC_VER)
static __forceinline
#else
static inline
#endif
__m128i ghash_acc_reduce(__m512i lo, __m512i mi, __m512i hi)
{
    __m128i l = zmm_hsum_xor(lo);
    __m128i m = zmm_hsum_xor(mi);
    __m128i h = zmm_hsum_xor(hi);

    /* Karatsuba：k = lo ^ hi ^ cross，故 cross = k ^ lo ^ hi */
    m = _mm_xor_si128(m, _mm_xor_si128(l, h));
    l = _mm_xor_si128(l, _mm_slli_si128(m, 8));
    h = _mm_xor_si128(h, _mm_srli_si128(m, 8));
    return ghash_reduce(l, h);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512vl,avx512bw,ssse3")))
#endif
static __m512i load_bswap4(const uint8_t *p)
{
    const __m128i bswap =
        _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    __m512i x = _mm512_loadu_si512((const void *)p);
    __m512i m = _mm512_broadcast_i32x4(bswap);
    return _mm512_shuffle_epi8(x, m);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512vl")))
#endif
static void build_hvec_one(__m512i hvec[CL_GCM_H_POWERS],
                           __m512i hpvec[CL_GCM_H_POWERS],
                           const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                       const uint64_t h_pow_lo[CL_GCM_H_POWERS], int idx0)
{
    /* idx0 = 幂次下标（N-1=H^N ... 0=H^1），连续 4 个递减 */
    __m128i h0 = _mm_set_epi64x((long long)h_pow_hi[idx0],
                                (long long)h_pow_lo[idx0]);
    __m128i h1 = _mm_set_epi64x((long long)h_pow_hi[idx0 - 1],
                                (long long)h_pow_lo[idx0 - 1]);
    __m128i h2 = _mm_set_epi64x((long long)h_pow_hi[idx0 - 2],
                                (long long)h_pow_lo[idx0 - 2]);
    __m128i h3 = _mm_set_epi64x((long long)h_pow_hi[idx0 - 3],
                                (long long)h_pow_lo[idx0 - 3]);
    {
        __m512i v = _mm512_inserti32x4(
            _mm512_inserti32x4(
                _mm512_inserti32x4(_mm512_castsi128_si512(h0), h1, 1), h2, 2),
            h3, 3);

        _mm512_storeu_si512(hvec + idx0, v);
        _mm512_storeu_si512(
            hpvec + idx0,
            _mm512_xor_si512(v, _mm512_shuffle_epi32(v, 0x4e)));
    }
}

/*
 * VAES-16 CTR ∥ 上一窗 VPCLMUL-GHASH（同 EVEX 域，无 zeroupper）。
 * AES 中间轮与 4×VPCLMUL 组交错。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512vl,avx512bw,vaes,vpclmulqdq,pclmul,ssse3")))
#endif
static void vaes_gcm16_fuse_vpclmul(const AesCtx *ctx, uint8_t counter[16],
                                    const uint8_t *in, uint8_t *out,
                                    const uint8_t *prev, uint64_t *y_hi,
                                    uint64_t *y_lo,
                                    const __m512i hvec[CL_GCM_H_POWERS],
                                    const __m512i hpvec[CL_GCM_H_POWERS])
{
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
    __m512i z0, z1, z2, z3, k;
    __m512i glo = _mm512_setzero_si512();
    __m512i gmi = _mm512_setzero_si512();
    __m512i ghi = _mm512_setzero_si512();
    int r, nr = ctx->rounds;
    int gdone = 0; /* 已完成的 GHASH 块组（每组 4） */
    const int htop = 15; /* 用 H^16..H^1 */

    ctr32_prepare4(counter, &z0, &z1, &z2, &z3);

    k = _mm512_broadcast_i32x4(rk[0]);
    z0 = _mm512_xor_si512(z0, k);
    z1 = _mm512_xor_si512(z1, k);
    z2 = _mm512_xor_si512(z2, k);
    z3 = _mm512_xor_si512(z3, k);

    if (prev != NULL) {
        __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
        __m512i x = load_bswap4(prev);
        x = _mm512_mask_xor_epi64(x, (__mmask8)0x3,
                                  x, _mm512_castsi128_si512(y));
        ghash4_vpclmul_acc(x, hvec[htop], hpvec[htop], &glo, &gmi, &ghi);
        gdone = 1;
    }

    for (r = 1; r < nr; r++) {
        int rem = nr - 1 - r;
        int want;

        k = _mm512_broadcast_i32x4(rk[r]);
        z0 = _mm512_aesenc_epi128(z0, k);
        z1 = _mm512_aesenc_epi128(z1, k);
        z2 = _mm512_aesenc_epi128(z2, k);
        z3 = _mm512_aesenc_epi128(z3, k);

        if (prev != NULL && gdone < 4) {
            want = (4 - gdone + rem) / (rem + 1);
            if (want < 1)
                want = 1;
            while (want-- > 0 && gdone < 4) {
                int bi = gdone * 4;
                ghash4_vpclmul_acc(load_bswap4(prev + (size_t)bi * 16),
                                   hvec[htop - bi], hpvec[htop - bi], &glo, &gmi, &ghi);
                gdone++;
            }
        }
    }

    k = _mm512_broadcast_i32x4(rk[nr]);
    z0 = _mm512_aesenclast_epi128(z0, k);
    z1 = _mm512_aesenclast_epi128(z1, k);
    z2 = _mm512_aesenclast_epi128(z2, k);
    z3 = _mm512_aesenclast_epi128(z3, k);

    _mm512_storeu_si512(
        out, _mm512_xor_si512(z0, _mm512_loadu_si512((const void *)in)));
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 64),
        _mm512_xor_si512(z1, _mm512_loadu_si512((const void *)(in + 64))));
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 128),
        _mm512_xor_si512(z2, _mm512_loadu_si512((const void *)(in + 128))));
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 192),
        _mm512_xor_si512(z3, _mm512_loadu_si512((const void *)(in + 192))));

    if (prev != NULL) {
        while (gdone < 4) {
            int bi = gdone * 4;
            ghash4_vpclmul_acc(load_bswap4(prev + (size_t)bi * 16),
                               hvec[htop - bi], hpvec[htop - bi], &glo, &gmi, &ghi);
            gdone++;
        }
        {
            __m128i y = ghash_acc_reduce(glo, gmi, ghi);
            *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
            *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
        }
    }
}

/*
 * AES-256：512B（32 块）窗 —— 8×schoolbook 对 13 轮中间 AES，吃掉多余轮次。
 * 未约化积在 ZMM 里加满 32 块后只 reduce 一次。
 */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512vl,avx512bw,vaes,vpclmulqdq,pclmul,ssse3")))
#endif
static void vaes_gcm32_fuse_vpclmul(const AesCtx *ctx, uint8_t counter[16],
                                    const uint8_t *in, uint8_t *out,
                                    const uint8_t *prev, uint64_t *y_hi,
                                    uint64_t *y_lo,
                                    const __m512i hvec[CL_GCM_H_POWERS],
                                    const __m512i hpvec[CL_GCM_H_POWERS])
{
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
    __m512i z[8];
    __m512i k;
    __m512i glo = _mm512_setzero_si512();
    __m512i gmi = _mm512_setzero_si512();
    __m512i ghi = _mm512_setzero_si512();
    int r, nr = ctx->rounds;
    int gdone = 0;
    int i;
    const int htop = 31;

    ctr32_prepare4(counter, &z[0], &z[1], &z[2], &z[3]);
    ctr32_prepare4(counter, &z[4], &z[5], &z[6], &z[7]);

    k = _mm512_broadcast_i32x4(rk[0]);
    for (i = 0; i < 8; i++)
        z[i] = _mm512_xor_si512(z[i], k);

    if (prev != NULL) {
        __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
        __m512i x = load_bswap4(prev);
        x = _mm512_mask_xor_epi64(x, (__mmask8)0x3,
                                  x, _mm512_castsi128_si512(y));
        ghash4_vpclmul_acc(x, hvec[htop], hpvec[htop], &glo, &gmi, &ghi);
        gdone = 1;
    }

    for (r = 1; r < nr; r++) {
        int rem = nr - 1 - r;
        int want;

        k = _mm512_broadcast_i32x4(rk[r]);
        for (i = 0; i < 8; i++)
            z[i] = _mm512_aesenc_epi128(z[i], k);

        if (prev != NULL && gdone < 8) {
            want = (8 - gdone + rem) / (rem + 1);
            if (want < 1)
                want = 1;
            while (want-- > 0 && gdone < 8) {
                int bi = gdone * 4;
                ghash4_vpclmul_acc(load_bswap4(prev + (size_t)bi * 16),
                                   hvec[htop - bi], hpvec[htop - bi], &glo, &gmi, &ghi);
                gdone++;
            }
        }
    }

    k = _mm512_broadcast_i32x4(rk[nr]);
    for (i = 0; i < 8; i++) {
        z[i] = _mm512_aesenclast_epi128(z[i], k);
        _mm512_storeu_si512(
            (__m512i *)(void *)(out + (size_t)i * 64u),
            _mm512_xor_si512(
                z[i], _mm512_loadu_si512((const void *)(in + (size_t)i * 64u))));
    }

    if (prev != NULL) {
        while (gdone < 8) {
            int bi = gdone * 4;
            ghash4_vpclmul_acc(load_bswap4(prev + (size_t)bi * 16),
                               hvec[htop - bi], hpvec[htop - bi], &glo, &gmi, &ghi);
            gdone++;
        }
        {
            __m128i y = ghash_acc_reduce(glo, gmi, ghi);
            *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
            *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
        }
    }
}

/* 无 VPCLMUL：VAES 轮 ∥ VEX-PCLMUL（仍避免 zeroupper） */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx,vaes,pclmul,ssse3")))
#endif
static void vaes_gcm16_fuse_vex(const AesCtx *ctx, uint8_t counter[16],
                                const uint8_t *in, uint8_t *out,
                                const uint8_t *prev, uint64_t *y_hi,
                                uint64_t *y_lo,
                                const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                                const uint64_t h_pow_lo[CL_GCM_H_POWERS])
{
    const __m128i bswap =
        _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    const __m128i *rk = (const __m128i *)(const void *)ctx->rk;
    __m512i z0, z1, z2, z3, k;
    __m128i lo = _mm_setzero_si128();
    __m128i hi = _mm_setzero_si128();
    int r, bi = 0, nr = ctx->rounds;

    ctr32_prepare4(counter, &z0, &z1, &z2, &z3);

    k = _mm512_broadcast_i32x4(rk[0]);
    z0 = _mm512_xor_si512(z0, k);
    z1 = _mm512_xor_si512(z1, k);
    z2 = _mm512_xor_si512(z2, k);
    z3 = _mm512_xor_si512(z3, k);

    if (prev != NULL) {
        __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
        __m128i x =
            _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)prev), bswap);
        ghash_prod_acc(_mm_xor_si128(y, x),
                       _mm_set_epi64x((long long)h_pow_hi[15],
                                      (long long)h_pow_lo[15]),
                       &lo, &hi);
        bi = 1;
    }

    for (r = 1; r < nr; r++) {
        int rem = nr - 1 - r;
        int left = 16 - bi;
        int take;

        k = _mm512_broadcast_i32x4(rk[r]);
        z0 = _mm512_aesenc_epi128(z0, k);
        z1 = _mm512_aesenc_epi128(z1, k);
        z2 = _mm512_aesenc_epi128(z2, k);
        z3 = _mm512_aesenc_epi128(z3, k);

        if (prev != NULL && left > 0) {
            take = rem > 0 ? (left + rem) / (rem + 1) : left;
            if (take < 1)
                take = 1;
            while (take-- > 0 && bi < 16) {
                __m128i x = _mm_shuffle_epi8(
                    _mm_loadu_si128((const __m128i *)(prev + (size_t)bi * 16)),
                    bswap);
                ghash_prod_acc(x,
                               _mm_set_epi64x((long long)h_pow_hi[15 - bi],
                                              (long long)h_pow_lo[15 - bi]),
                               &lo, &hi);
                bi++;
            }
        }
    }

    k = _mm512_broadcast_i32x4(rk[nr]);
    z0 = _mm512_aesenclast_epi128(z0, k);
    z1 = _mm512_aesenclast_epi128(z1, k);
    z2 = _mm512_aesenclast_epi128(z2, k);
    z3 = _mm512_aesenclast_epi128(z3, k);

    _mm512_storeu_si512(
        out, _mm512_xor_si512(z0, _mm512_loadu_si512((const void *)in)));
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 64),
        _mm512_xor_si512(z1, _mm512_loadu_si512((const void *)(in + 64))));
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 128),
        _mm512_xor_si512(z2, _mm512_loadu_si512((const void *)(in + 128))));
    _mm512_storeu_si512(
        (__m512i *)(void *)(out + 192),
        _mm512_xor_si512(z3, _mm512_loadu_si512((const void *)(in + 192))));

    if (prev != NULL) {
        while (bi < 16) {
            __m128i x = _mm_shuffle_epi8(
                _mm_loadu_si128((const __m128i *)(prev + (size_t)bi * 16)),
                bswap);
            ghash_prod_acc(x,
                           _mm_set_epi64x((long long)h_pow_hi[15 - bi],
                                          (long long)h_pow_lo[15 - bi]),
                           &lo, &hi);
            bi++;
        }
        {
            __m128i y = ghash_reduce(lo, hi);
            *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
            *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
        }
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512vl,avx512bw,vpclmulqdq,pclmul,ssse3")))
#endif
static void ghash16_vpclmul(uint64_t *y_hi, uint64_t *y_lo,
                            const __m512i hvec[CL_GCM_H_POWERS],
                            const __m512i hpvec[CL_GCM_H_POWERS],
                            const uint8_t *data)
{
    __m512i glo = _mm512_setzero_si512();
    __m512i gmi = _mm512_setzero_si512();
    __m512i ghi = _mm512_setzero_si512();
    __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
    __m512i x = load_bswap4(data);
    int g;

    x = _mm512_mask_xor_epi64(x, (__mmask8)0x3, x, _mm512_castsi128_si512(y));
    ghash4_vpclmul_acc(x, hvec[15], hpvec[15], &glo, &gmi, &ghi);
    for (g = 1; g < 4; g++) {
        int bi = g * 4;
        ghash4_vpclmul_acc(load_bswap4(data + (size_t)bi * 16),
                           hvec[15 - bi], hpvec[15 - bi],
                           &glo, &gmi, &ghi);
    }
    y = ghash_acc_reduce(glo, gmi, ghi);
    *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
    *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512vl,avx512bw,vpclmulqdq,pclmul,ssse3")))
#endif
static void ghash32_vpclmul(uint64_t *y_hi, uint64_t *y_lo,
                            const __m512i hvec[CL_GCM_H_POWERS],
                            const __m512i hpvec[CL_GCM_H_POWERS],
                            const uint8_t *data)
{
    __m512i glo = _mm512_setzero_si512();
    __m512i gmi = _mm512_setzero_si512();
    __m512i ghi = _mm512_setzero_si512();
    __m128i y = _mm_set_epi64x((long long)*y_hi, (long long)*y_lo);
    __m512i x = load_bswap4(data);
    int g;

    x = _mm512_mask_xor_epi64(x, (__mmask8)0x3, x, _mm512_castsi128_si512(y));
    ghash4_vpclmul_acc(x, hvec[31], hpvec[31], &glo, &gmi, &ghi);
    for (g = 1; g < 8; g++) {
        int bi = g * 4;
        ghash4_vpclmul_acc(load_bswap4(data + (size_t)bi * 16),
                           hvec[31 - bi], hpvec[31 - bi],
                           &glo, &gmi, &ghi);
    }
    y = ghash_acc_reduce(glo, gmi, ghi);
    *y_lo = (uint64_t)_mm_cvtsi128_si64(y);
    *y_hi = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(y, 8));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx,pclmul,ssse3")))
#endif
static void ghash16_vex(uint64_t *y_hi, uint64_t *y_lo,
                        const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                        const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                        const uint8_t *data)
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

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx512f,avx512vl,avx512bw,avx,vaes,vpclmulqdq,pclmul,ssse3")))
#endif
size_t cl_aes_vaes_gcm_crypt(const AesCtx *ctx, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t len,
                             uint64_t *y_hi, uint64_t *y_lo,
                             const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                             const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                             int encrypt)
{
    size_t off = 0;
    size_t n = len - (len % 256u);
    const uint8_t *prev = NULL;
    int use_vp = vaes_gcm_has_vpclmul();
    int use32 = 0;
    size_t prev_span = 256u;
    __m512i hvec[CL_GCM_H_POWERS];
    __m512i hpvec[CL_GCM_H_POWERS];
    int hv;

    if (!cl_aes_vaes_gcm_available() || ctx == NULL || !aes_is_ni(ctx) || n == 0)
        return 0;

    /* 512B 窗：8×ghash4 与 VAES 叠算。实测 AES-128 用 256B 窗更快；
     * 192/256 轮次更多，512B 窗仍有收益。 */
    use32 = use_vp && (n >= 512u) && (ctx->rounds != 10);

    /* 只构建窗口实际消费的组：每组覆盖 H^top..H^(top-3)，步进 4。 */
    {
        int hmax = use32 ? 31 : 15;
        for (hv = 3; hv <= hmax; hv += 4)
            build_hvec_one(hvec, hpvec, h_pow_hi, h_pow_lo, hv);
    }

    if (use32) {
        size_t n32 = n - (n % 512u);
        while (off + 512u <= n32) {
            vaes_gcm32_fuse_vpclmul(ctx, counter, in + off, out + off, prev,
                                    y_hi, y_lo, hvec, hpvec);
            prev = encrypt ? (out + off) : (in + off);
            prev_span = 512u;
            off += 512u;
        }
        /* 512B prev 不能交给 16 块 fuse（htop=15）；先独立 GHASH 再切窗 */
        if (prev != NULL && off + 256u <= n) {
            ghash32_vpclmul(y_hi, y_lo, hvec, hpvec, prev);
            prev = NULL;
            prev_span = 256u;
        }
    }

    while (off + 256u <= n) {
        if (use_vp)
            vaes_gcm16_fuse_vpclmul(ctx, counter, in + off, out + off, prev,
                                    y_hi, y_lo, hvec, hpvec);
        else
            vaes_gcm16_fuse_vex(ctx, counter, in + off, out + off, prev, y_hi,
                                y_lo, h_pow_hi, h_pow_lo);
        prev = encrypt ? (out + off) : (in + off);
        prev_span = 256u;
        off += 256u;
    }
    if (prev != NULL) {
        if (use_vp && prev_span == 512u)
            ghash32_vpclmul(y_hi, y_lo, hvec, hpvec, prev);
        else if (use_vp)
            ghash16_vpclmul(y_hi, y_lo, hvec, hpvec, prev);
        else
            ghash16_vex(y_hi, y_lo, h_pow_hi, h_pow_lo, prev);
    }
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
