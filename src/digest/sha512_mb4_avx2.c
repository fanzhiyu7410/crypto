/*
 * SHA-512 4 路 AVX2 SIMD 多缓冲（四条独立消息并行）。
 * 自研 intrinsics；GCC/Clang 生成 AVX2 指令。不加速单流。
 */
#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/cpu.h"

#include <string.h>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define CL_SHA512_MB4_AVX2 1
#include <immintrin.h>
#endif

#if defined(CL_SHA512_MB4_AVX2)

static const uint64_t K512_MB4[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
    0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
    0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
    0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
    0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
    0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
    0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
    0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
    0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
    0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
    0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

typedef __m256i v4u64;

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
static v4u64 v4_rotr(v4u64 x, unsigned n)
{
    return _mm256_or_si256(_mm256_srli_epi64(x, n),
                           _mm256_slli_epi64(x, 64u - n));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
static v4u64 v4_load4_be64(const uint8_t *p0, const uint8_t *p1,
                           const uint8_t *p2, const uint8_t *p3, size_t off)
{
    return _mm256_set_epi64x((long long)cl_load_be64(p3 + off),
                             (long long)cl_load_be64(p2 + off),
                             (long long)cl_load_be64(p1 + off),
                             (long long)cl_load_be64(p0 + off));
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
static void sha512_mb4_compress(v4u64 h[8], const uint8_t *b0, const uint8_t *b1,
                                const uint8_t *b2, const uint8_t *b3)
{
    v4u64 w[80];
    v4u64 a, b, c, d, e, f, g, hh;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = v4_load4_be64(b0, b1, b2, b3, (size_t)i * 8u);
    for (i = 16; i < 80; i++) {
        v4u64 s0 = _mm256_xor_si256(
            v4_rotr(w[i - 15], 1),
            _mm256_xor_si256(v4_rotr(w[i - 15], 8),
                             _mm256_srli_epi64(w[i - 15], 7)));
        v4u64 s1 = _mm256_xor_si256(
            v4_rotr(w[i - 2], 19),
            _mm256_xor_si256(v4_rotr(w[i - 2], 61),
                             _mm256_srli_epi64(w[i - 2], 6)));
        w[i] = _mm256_add_epi64(
            _mm256_add_epi64(w[i - 16], s0),
            _mm256_add_epi64(w[i - 7], s1));
    }

    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    e = h[4];
    f = h[5];
    g = h[6];
    hh = h[7];

    for (i = 0; i < 80; i++) {
        v4u64 s1 = _mm256_xor_si256(
            v4_rotr(e, 14), _mm256_xor_si256(v4_rotr(e, 18), v4_rotr(e, 41)));
        v4u64 ch = _mm256_xor_si256(_mm256_and_si256(e, f),
                                    _mm256_andnot_si256(e, g));
        v4u64 k = _mm256_set1_epi64x((long long)K512_MB4[i]);
        v4u64 t1 = _mm256_add_epi64(
            _mm256_add_epi64(_mm256_add_epi64(hh, s1), ch),
            _mm256_add_epi64(k, w[i]));
        v4u64 s0 = _mm256_xor_si256(
            v4_rotr(a, 28), _mm256_xor_si256(v4_rotr(a, 34), v4_rotr(a, 39)));
        v4u64 maj = _mm256_xor_si256(
            _mm256_and_si256(a, b),
            _mm256_xor_si256(_mm256_and_si256(a, c), _mm256_and_si256(b, c)));
        v4u64 t2 = _mm256_add_epi64(s0, maj);

        hh = g;
        g = f;
        f = e;
        e = _mm256_add_epi64(d, t1);
        d = c;
        c = b;
        b = a;
        a = _mm256_add_epi64(t1, t2);
    }

    h[0] = _mm256_add_epi64(h[0], a);
    h[1] = _mm256_add_epi64(h[1], b);
    h[2] = _mm256_add_epi64(h[2], c);
    h[3] = _mm256_add_epi64(h[3], d);
    h[4] = _mm256_add_epi64(h[4], e);
    h[5] = _mm256_add_epi64(h[5], f);
    h[6] = _mm256_add_epi64(h[6], g);
    h[7] = _mm256_add_epi64(h[7], hh);
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
static void sha512_mb4_extract(const v4u64 h[8], uint64_t out[4][8])
{
    int lane, i;
    uint64_t tmp[4] __attribute__((aligned(32)));

    for (i = 0; i < 8; i++) {
        _mm256_store_si256((__m256i *)tmp, h[i]);
        for (lane = 0; lane < 4; lane++)
            out[lane][i] = tmp[lane];
    }
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("avx2")))
#endif
static void sha512_mb4_avx2(const uint8_t *d0, const uint8_t *d1,
                            const uint8_t *d2, const uint8_t *d3, size_t len,
                            uint8_t out0[64], uint8_t out1[64], uint8_t out2[64],
                            uint8_t out3[64])
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
        0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    v4u64 h[8];
    uint64_t lane[4][8];
    size_t nblocks = len / 128u;
    size_t rem = len % 128u;
    size_t i;
    DigestCtx ctx[4];
    uint8_t *outs[4];
    const uint8_t *datas[4];
    int j;

    for (i = 0; i < 8; i++)
        h[i] = _mm256_set1_epi64x((long long)iv[i]);

    for (i = 0; i < nblocks; i++)
        sha512_mb4_compress(h, d0 + i * 128, d1 + i * 128, d2 + i * 128,
                            d3 + i * 128);

    sha512_mb4_extract(h, lane);
    datas[0] = d0;
    datas[1] = d1;
    datas[2] = d2;
    datas[3] = d3;
    outs[0] = out0;
    outs[1] = out1;
    outs[2] = out2;
    outs[3] = out3;

    for (j = 0; j < 4; j++) {
        sha512_init(&ctx[j]);
        memcpy(ctx[j].u.h64.h, lane[j], sizeof(lane[j]));
        ctx[j].u.h64.total = (uint64_t)nblocks * 128u;
        ctx[j].u.h64.pos = 0;
        if (rem > 0)
            sha512_update(&ctx[j], datas[j] + nblocks * 128u, rem);
        sha512_final(&ctx[j], outs[j]);
    }
}

#endif /* CL_SHA512_MB4_AVX2 */

void cl_sha512_mb4(const uint8_t *d0, const uint8_t *d1, const uint8_t *d2,
                   const uint8_t *d3, size_t len, uint8_t out0[64],
                   uint8_t out1[64], uint8_t out2[64], uint8_t out3[64])
{
#if defined(CL_SHA512_MB4_AVX2)
    if (cl_cpu_features() & CL_CPU_AVX2) {
        sha512_mb4_avx2(d0, d1, d2, d3, len, out0, out1, out2, out3);
        return;
    }
#endif
    /* 回退：两对 mb2 或四次单流 */
    cl_sha512_mb2(d0, d1, len, out0, out1);
    cl_sha512_mb2(d2, d3, len, out2, out3);
}
