/*
 * SHA-512 using ARMv8.2-SHA512 extension.
 * Runtime-gated by CL_CPU_ARM_SHA512; compiled with +sha3 target attribute.
 * Instruction sequence follows OpenSSL sha512-armv8 (Apache-2.0).
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>

static const uint64_t K512[80] __attribute__((aligned(16))) = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL,
    0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
    0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL,
    0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
    0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL,
    0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL,
    0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL,
    0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL,
    0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
    0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL,
    0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
    0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL,
    0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL,
    0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
    0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL,
    0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
    0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

int cl_sha512_armv8_available(void)
{
    return (cl_cpu_features() & CL_CPU_ARM_SHA512) ? 1 : 0;
}

#if defined(__clang__)
__attribute__((target("sha3")))
#endif
static inline uint64x2_t load_be64(const uint8_t *p)
{
    return vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(p)));
}

#if defined(__clang__)
__attribute__((target("sha3")))
#endif
static inline void sha512_step(uint64x2_t *ab, uint64x2_t *cd_base,
                               uint64x2_t *cd_cur, uint64x2_t *ef,
                               uint64x2_t *gh, uint64x2_t *cd_next,
                               uint64x2_t *msg, uint64x2_t msg1,
                               uint64x2_t msg4, uint64x2_t msg5,
                               uint64x2_t msg7, const uint64_t **k)
{
    uint64x2_t wk = vaddq_u64(*msg, vld1q_u64(*k));
    *k += 2;
    wk = vextq_u64(wk, wk, 1);
    {
        uint64x2_t fg = vextq_u64(*ef, *gh, 1);
        uint64x2_t de = vextq_u64(*cd_cur, *ef, 1);
        uint64x2_t sum = vaddq_u64(*gh, wk);
        *msg = vsha512su1q_u64(vsha512su0q_u64(*msg, msg1), msg7,
                               vextq_u64(msg4, msg5, 1));
        sum = vsha512hq_u64(sum, fg, de);
        *cd_next = vaddq_u64(*cd_base, sum);
        *gh = vsha512h2q_u64(sum, *cd_base, *ab);
    }
}

#if defined(__clang__)
__attribute__((target("sha3")))
#endif
static inline void sha512_step_last(uint64x2_t *ab, uint64x2_t *cd_base,
                                    uint64x2_t *cd_cur, uint64x2_t *ef,
                                    uint64x2_t *gh, uint64x2_t *cd_next,
                                    uint64x2_t msg, const uint64_t **k)
{
    uint64x2_t wk = vaddq_u64(msg, vld1q_u64(*k));
    *k += 2;
    wk = vextq_u64(wk, wk, 1);
    {
        uint64x2_t fg = vextq_u64(*ef, *gh, 1);
        uint64x2_t de = vextq_u64(*cd_cur, *ef, 1);
        uint64x2_t sum = vaddq_u64(*gh, wk);
        sum = vsha512hq_u64(sum, fg, de);
        *cd_next = vaddq_u64(*cd_base, sum);
        *gh = vsha512h2q_u64(sum, *cd_base, *ab);
    }
}

#if defined(__clang__)
__attribute__((target("sha3")))
#endif
void cl_sha512_armv8_blocks(uint64_t state[8], const uint8_t *data, size_t nblocks)
{
    /* OpenSSL mapping: v0=ab{a,b} v1=cd{c,d} v2=ef{e,f} v3=gh{g,h}, v4 rolling cd */
    uint64x2_t v0 = vld1q_u64(state + 0);
    uint64x2_t v1 = vld1q_u64(state + 2);
    uint64x2_t v2 = vld1q_u64(state + 4);
    uint64x2_t v3 = vld1q_u64(state + 6);

    for (size_t i = 0; i < nblocks; i++) {
        const uint8_t *blk = data + i * 128u;
        const uint64_t *k = K512;
        uint64x2_t v0s = v0, v1s = v1, v2s = v2, v3s = v3;
        uint64x2_t v4 = v1;

        uint64x2_t m0 = load_be64(blk + 0);
        uint64x2_t m1 = load_be64(blk + 16);
        uint64x2_t m2 = load_be64(blk + 32);
        uint64x2_t m3 = load_be64(blk + 48);
        uint64x2_t m4 = load_be64(blk + 64);
        uint64x2_t m5 = load_be64(blk + 80);
        uint64x2_t m6 = load_be64(blk + 96);
        uint64x2_t m7 = load_be64(blk + 112);

        sha512_step(&v0, &v1, &v1, &v2, &v3, &v4, &m0, m1, m4, m5, m7, &k);
        sha512_step(&v3, &v0, &v4, &v1, &v2, &v1, &m1, m2, m5, m6, m0, &k);
        sha512_step(&v2, &v3, &v1, &v0, &v4, &v0, &m2, m3, m6, m7, m1, &k);
        sha512_step(&v4, &v2, &v0, &v3, &v1, &v3, &m3, m4, m7, m0, m2, &k);

        sha512_step(&v1, &v4, &v3, &v2, &v0, &v2, &m4, m5, m0, m1, m3, &k);
        sha512_step(&v0, &v1, &v2, &v4, &v3, &v4, &m5, m6, m1, m2, m4, &k);
        sha512_step(&v3, &v0, &v4, &v1, &v2, &v1, &m6, m7, m2, m3, m5, &k);
        sha512_step(&v2, &v3, &v1, &v0, &v4, &v0, &m7, m0, m3, m4, m6, &k);

        sha512_step(&v4, &v2, &v0, &v3, &v1, &v3, &m0, m1, m4, m5, m7, &k);
        sha512_step(&v1, &v4, &v3, &v2, &v0, &v2, &m1, m2, m5, m6, m0, &k);
        sha512_step(&v0, &v1, &v2, &v4, &v3, &v4, &m2, m3, m6, m7, m1, &k);
        sha512_step(&v3, &v0, &v4, &v1, &v2, &v1, &m3, m4, m7, m0, m2, &k);

        sha512_step(&v2, &v3, &v1, &v0, &v4, &v0, &m4, m5, m0, m1, m3, &k);
        sha512_step(&v4, &v2, &v0, &v3, &v1, &v3, &m5, m6, m1, m2, m4, &k);
        sha512_step(&v1, &v4, &v3, &v2, &v0, &v2, &m6, m7, m2, m3, m5, &k);
        sha512_step(&v0, &v1, &v2, &v4, &v3, &v4, &m7, m0, m3, m4, m6, &k);

        sha512_step(&v3, &v0, &v4, &v1, &v2, &v1, &m0, m1, m4, m5, m7, &k);
        sha512_step(&v2, &v3, &v1, &v0, &v4, &v0, &m1, m2, m5, m6, m0, &k);
        sha512_step(&v4, &v2, &v0, &v3, &v1, &v3, &m2, m3, m6, m7, m1, &k);
        sha512_step(&v1, &v4, &v3, &v2, &v0, &v2, &m3, m4, m7, m0, m2, &k);

        sha512_step(&v0, &v1, &v2, &v4, &v3, &v4, &m4, m5, m0, m1, m3, &k);
        sha512_step(&v3, &v0, &v4, &v1, &v2, &v1, &m5, m6, m1, m2, m4, &k);
        sha512_step(&v2, &v3, &v1, &v0, &v4, &v0, &m6, m7, m2, m3, m5, &k);
        sha512_step(&v4, &v2, &v0, &v3, &v1, &v3, &m7, m0, m3, m4, m6, &k);

        sha512_step(&v1, &v4, &v3, &v2, &v0, &v2, &m0, m1, m4, m5, m7, &k);
        sha512_step(&v0, &v1, &v2, &v4, &v3, &v4, &m1, m2, m5, m6, m0, &k);
        sha512_step(&v3, &v0, &v4, &v1, &v2, &v1, &m2, m3, m6, m7, m1, &k);
        sha512_step(&v2, &v3, &v1, &v0, &v4, &v0, &m3, m4, m7, m0, m2, &k);

        sha512_step(&v4, &v2, &v0, &v3, &v1, &v3, &m4, m5, m0, m1, m3, &k);
        sha512_step(&v1, &v4, &v3, &v2, &v0, &v2, &m5, m6, m1, m2, m4, &k);
        sha512_step(&v0, &v1, &v2, &v4, &v3, &v4, &m6, m7, m2, m3, m5, &k);
        sha512_step(&v3, &v0, &v4, &v1, &v2, &v1, &m7, m0, m3, m4, m6, &k);

        sha512_step_last(&v2, &v3, &v1, &v0, &v4, &v0, m0, &k);
        sha512_step_last(&v4, &v2, &v0, &v3, &v1, &v3, m1, &k);
        sha512_step_last(&v1, &v4, &v3, &v2, &v0, &v2, m2, &k);
        sha512_step_last(&v0, &v1, &v2, &v4, &v3, &v4, m3, &k);
        sha512_step_last(&v3, &v0, &v4, &v1, &v2, &v1, m4, &k);
        sha512_step_last(&v2, &v3, &v1, &v0, &v4, &v0, m5, &k);
        sha512_step_last(&v4, &v2, &v0, &v3, &v1, &v3, m6, &k);
        sha512_step_last(&v1, &v4, &v3, &v2, &v0, &v2, m7, &k);

        v0 = vaddq_u64(v0, v0s);
        v1 = vaddq_u64(v1, v1s);
        v2 = vaddq_u64(v2, v2s);
        v3 = vaddq_u64(v3, v3s);
    }

    vst1q_u64(state + 0, v0);
    vst1q_u64(state + 2, v1);
    vst1q_u64(state + 4, v2);
    vst1q_u64(state + 6, v3);
}

#else

int cl_sha512_armv8_available(void)
{
    return 0;
}

void cl_sha512_armv8_blocks(uint64_t state[8], const uint8_t *data, size_t nblocks)
{
    (void)state;
    (void)data;
    (void)nblocks;
}

#endif
