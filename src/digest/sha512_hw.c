/*
 * SHA-512：BMI2 RORX 压缩（打破旋转假依赖）。
 * 无 SHA-NI 类专用指令时，这是 x86-64 上相对标量较稳妥的加速手段。
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#define CL_SHA512_BMI2 1
#endif

#if defined(CL_SHA512_BMI2)

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("bmi2")))
static uint64_t sha512_rorx(uint64_t x, unsigned n)
{
    uint64_t r;
    /* n 为编译期常量时由约束保证编码为立即数 */
    __asm__("rorx %2, %1, %0" : "=r"(r) : "r"(x), "J"(n));
    return r;
}
#else
static uint64_t sha512_rorx(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64u - n));
}
#endif

static const uint64_t K512_HW[80] = {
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

#define SHA512_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define SHA512_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA512_S0(x) \
    (sha512_rorx((x), 28) ^ sha512_rorx((x), 34) ^ sha512_rorx((x), 39))
#define SHA512_S1(x) \
    (sha512_rorx((x), 14) ^ sha512_rorx((x), 18) ^ sha512_rorx((x), 41))
#define SHA512_G0(x) \
    (sha512_rorx((x), 1) ^ sha512_rorx((x), 8) ^ ((x) >> 7))
#define SHA512_G1(x) \
    (sha512_rorx((x), 19) ^ sha512_rorx((x), 61) ^ ((x) >> 6))

#define SHA512_RND(i, a, b, c, d, e, f, g, h)                                  \
    do {                                                                       \
        uint64_t t1_ = (h) + SHA512_S1(e) + SHA512_CH(e, f, g) + K512_HW[(i)] + \
                       w[(i)];                                                 \
        uint64_t t2_ = SHA512_S0(a) + SHA512_MAJ(a, b, c);                     \
        (d) += t1_;                                                            \
        (h) = t1_ + t2_;                                                       \
    } while (0)

#define SHA512_BLK(i0, a, b, c, d, e, f, g, h)                                 \
    do {                                                                       \
        SHA512_RND((i0) + 0, a, b, c, d, e, f, g, h);                          \
        SHA512_RND((i0) + 1, h, a, b, c, d, e, f, g);                          \
        SHA512_RND((i0) + 2, g, h, a, b, c, d, e, f);                          \
        SHA512_RND((i0) + 3, f, g, h, a, b, c, d, e);                          \
        SHA512_RND((i0) + 4, e, f, g, h, a, b, c, d);                          \
        SHA512_RND((i0) + 5, d, e, f, g, h, a, b, c);                          \
        SHA512_RND((i0) + 6, c, d, e, f, g, h, a, b);                          \
        SHA512_RND((i0) + 7, b, c, d, e, f, g, h, a);                          \
        SHA512_RND((i0) + 8, a, b, c, d, e, f, g, h);                          \
        SHA512_RND((i0) + 9, h, a, b, c, d, e, f, g);                          \
        SHA512_RND((i0) + 10, g, h, a, b, c, d, e, f);                         \
        SHA512_RND((i0) + 11, f, g, h, a, b, c, d, e);                         \
        SHA512_RND((i0) + 12, e, f, g, h, a, b, c, d);                         \
        SHA512_RND((i0) + 13, d, e, f, g, h, a, b, c);                         \
        SHA512_RND((i0) + 14, c, d, e, f, g, h, a, b);                         \
        SHA512_RND((i0) + 15, b, c, d, e, f, g, h, a);                         \
    } while (0)

#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("bmi2")))
#endif
static void sha512_transform_bmi2(uint64_t state[8], const uint8_t *data,
                                  size_t blocks)
{
    size_t b;

    for (b = 0; b < blocks; b++, data += 128) {
        uint64_t w[80];
        uint64_t a, b0, c, d, e, f, g, h;
        int i;

        for (i = 0; i < 16; i++) {
            const uint8_t *p = data + i * 8;
            w[i] = ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
                   ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
                   ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
                   ((uint64_t)p[6] << 8) | (uint64_t)p[7];
        }
        for (i = 16; i < 80; i++)
            w[i] = SHA512_G1(w[i - 2]) + w[i - 7] + SHA512_G0(w[i - 15]) +
                   w[i - 16];

        a = state[0];
        b0 = state[1];
        c = state[2];
        d = state[3];
        e = state[4];
        f = state[5];
        g = state[6];
        h = state[7];

        SHA512_BLK(0, a, b0, c, d, e, f, g, h);
        SHA512_BLK(16, a, b0, c, d, e, f, g, h);
        SHA512_BLK(32, a, b0, c, d, e, f, g, h);
        SHA512_BLK(48, a, b0, c, d, e, f, g, h);
        SHA512_BLK(64, a, b0, c, d, e, f, g, h);

        state[0] += a;
        state[1] += b0;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }
}

#undef SHA512_BLK
#undef SHA512_RND
#undef SHA512_CH
#undef SHA512_MAJ
#undef SHA512_S0
#undef SHA512_S1
#undef SHA512_G0
#undef SHA512_G1

#endif /* CL_SHA512_BMI2 */

int cl_sha512_compress_hw(uint64_t h[8], const uint8_t block[128])
{
#if defined(CL_SHA512_BMI2)
    if (cl_cpu_features() & CL_CPU_BMI2) {
        sha512_transform_bmi2(h, block, 1);
        return 1;
    }
#else
    (void)h;
    (void)block;
#endif
    return 0;
}

size_t cl_sha512_update_hw(uint64_t h[8], const uint8_t *data, size_t len)
{
#if defined(CL_SHA512_BMI2)
    size_t blocks;

    if (!(cl_cpu_features() & CL_CPU_BMI2) || data == NULL || len < 128)
        return 0;
    blocks = len / 128u;
    sha512_transform_bmi2(h, data, blocks);
    return blocks * 128u;
#else
    (void)h;
    (void)data;
    (void)len;
    return 0;
#endif
}
