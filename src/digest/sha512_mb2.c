/*
 * SHA-512 双缓冲：交错压缩两条独立消息，提高 ILP（不加速单流）。
 */
#include "digest/digest_internal.h"
#include "common/common.h"

#include <string.h>

static const uint64_t K512_MB[80] = {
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

#define S0(x) (cl_rotr64((x), 28) ^ cl_rotr64((x), 34) ^ cl_rotr64((x), 39))
#define S1(x) (cl_rotr64((x), 14) ^ cl_rotr64((x), 18) ^ cl_rotr64((x), 41))
#define G0(x) (cl_rotr64((x), 1) ^ cl_rotr64((x), 8) ^ ((x) >> 7))
#define G1(x) (cl_rotr64((x), 19) ^ cl_rotr64((x), 61) ^ ((x) >> 6))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

#define RND2(i, a0, b0, c0, d0, e0, f0, g0, h0, a1, b1, c1, d1, e1, f1, g1,   \
             h1)                                                               \
    do {                                                                       \
        uint64_t t10 = (h0) + S1(e0) + CH(e0, f0, g0) + K512_MB[(i)] + w0[(i)];\
        uint64_t t20 = S0(a0) + MAJ(a0, b0, c0);                               \
        uint64_t t11 = (h1) + S1(e1) + CH(e1, f1, g1) + K512_MB[(i)] + w1[(i)];\
        uint64_t t21 = S0(a1) + MAJ(a1, b1, c1);                               \
        (d0) += t10;                                                           \
        (h0) = t10 + t20;                                                      \
        (d1) += t11;                                                           \
        (h1) = t11 + t21;                                                      \
    } while (0)

#define BLK2(i0, a0, b0, c0, d0, e0, f0, g0, h0, a1, b1, c1, d1, e1, f1, g1,  \
             h1)                                                               \
    do {                                                                       \
        RND2((i0) + 0, a0, b0, c0, d0, e0, f0, g0, h0, a1, b1, c1, d1, e1, f1, \
             g1, h1);                                                          \
        RND2((i0) + 1, h0, a0, b0, c0, d0, e0, f0, g0, h1, a1, b1, c1, d1, e1, \
             f1, g1);                                                          \
        RND2((i0) + 2, g0, h0, a0, b0, c0, d0, e0, f0, g1, h1, a1, b1, c1, d1, \
             e1, f1);                                                          \
        RND2((i0) + 3, f0, g0, h0, a0, b0, c0, d0, e0, f1, g1, h1, a1, b1, c1, \
             d1, e1);                                                          \
        RND2((i0) + 4, e0, f0, g0, h0, a0, b0, c0, d0, e1, f1, g1, h1, a1, b1, \
             c1, d1);                                                          \
        RND2((i0) + 5, d0, e0, f0, g0, h0, a0, b0, c0, d1, e1, f1, g1, h1, a1, \
             b1, c1);                                                          \
        RND2((i0) + 6, c0, d0, e0, f0, g0, h0, a0, b0, c1, d1, e1, f1, g1, h1, \
             a1, b1);                                                          \
        RND2((i0) + 7, b0, c0, d0, e0, f0, g0, h0, a0, b1, c1, d1, e1, f1, g1, \
             h1, a1);                                                          \
        RND2((i0) + 8, a0, b0, c0, d0, e0, f0, g0, h0, a1, b1, c1, d1, e1, f1, \
             g1, h1);                                                          \
        RND2((i0) + 9, h0, a0, b0, c0, d0, e0, f0, g0, h1, a1, b1, c1, d1, e1, \
             f1, g1);                                                          \
        RND2((i0) + 10, g0, h0, a0, b0, c0, d0, e0, f0, g1, h1, a1, b1, c1,    \
             d1, e1, f1);                                                      \
        RND2((i0) + 11, f0, g0, h0, a0, b0, c0, d0, e0, f1, g1, h1, a1, b1,    \
             c1, d1, e1);                                                      \
        RND2((i0) + 12, e0, f0, g0, h0, a0, b0, c0, d0, e1, f1, g1, h1, a1,    \
             b1, c1, d1);                                                      \
        RND2((i0) + 13, d0, e0, f0, g0, h0, a0, b0, c0, d1, e1, f1, g1, h1,    \
             a1, b1, c1);                                                      \
        RND2((i0) + 14, c0, d0, e0, f0, g0, h0, a0, b0, c1, d1, e1, f1, g1,    \
             h1, a1, b1);                                                      \
        RND2((i0) + 15, b0, c0, d0, e0, f0, g0, h0, a0, b1, c1, d1, e1, f1,    \
             g1, h1, a1);                                                      \
    } while (0)

static void sha512_mb2_compress(uint64_t h0[8], uint64_t h1[8],
                                const uint8_t block0[128],
                                const uint8_t block1[128])
{
    uint64_t w0[80], w1[80];
    uint64_t a0, b0, c0, d0, e0, f0, g0, hh0;
    uint64_t a1, b1, c1, d1, e1, f1, g1, hh1;
    int i;

    for (i = 0; i < 16; i++) {
        w0[i] = cl_load_be64(block0 + i * 8);
        w1[i] = cl_load_be64(block1 + i * 8);
    }
    for (i = 16; i < 80; i++) {
        w0[i] = G1(w0[i - 2]) + w0[i - 7] + G0(w0[i - 15]) + w0[i - 16];
        w1[i] = G1(w1[i - 2]) + w1[i - 7] + G0(w1[i - 15]) + w1[i - 16];
    }

    a0 = h0[0];
    b0 = h0[1];
    c0 = h0[2];
    d0 = h0[3];
    e0 = h0[4];
    f0 = h0[5];
    g0 = h0[6];
    hh0 = h0[7];
    a1 = h1[0];
    b1 = h1[1];
    c1 = h1[2];
    d1 = h1[3];
    e1 = h1[4];
    f1 = h1[5];
    g1 = h1[6];
    hh1 = h1[7];

    BLK2(0, a0, b0, c0, d0, e0, f0, g0, hh0, a1, b1, c1, d1, e1, f1, g1, hh1);
    BLK2(16, a0, b0, c0, d0, e0, f0, g0, hh0, a1, b1, c1, d1, e1, f1, g1, hh1);
    BLK2(32, a0, b0, c0, d0, e0, f0, g0, hh0, a1, b1, c1, d1, e1, f1, g1, hh1);
    BLK2(48, a0, b0, c0, d0, e0, f0, g0, hh0, a1, b1, c1, d1, e1, f1, g1, hh1);
    BLK2(64, a0, b0, c0, d0, e0, f0, g0, hh0, a1, b1, c1, d1, e1, f1, g1, hh1);

    h0[0] += a0;
    h0[1] += b0;
    h0[2] += c0;
    h0[3] += d0;
    h0[4] += e0;
    h0[5] += f0;
    h0[6] += g0;
    h0[7] += hh0;
    h1[0] += a1;
    h1[1] += b1;
    h1[2] += c1;
    h1[3] += d1;
    h1[4] += e1;
    h1[5] += f1;
    h1[6] += g1;
    h1[7] += hh1;
}

void cl_sha512_mb2(const uint8_t *data0, const uint8_t *data1, size_t len,
                   uint8_t out0[64], uint8_t out1[64])
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
        0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    uint64_t h0[8], h1[8];
    size_t nblocks = len / 128u;
    size_t rem = len % 128u;
    size_t i;
    DigestCtx c0, c1;

    memcpy(h0, iv, sizeof(iv));
    memcpy(h1, iv, sizeof(iv));
    for (i = 0; i < nblocks; i++)
        sha512_mb2_compress(h0, h1, data0 + i * 128, data1 + i * 128);

    sha512_init(&c0);
    sha512_init(&c1);
    memcpy(c0.u.h64.h, h0, sizeof(h0));
    memcpy(c1.u.h64.h, h1, sizeof(h1));
    c0.u.h64.total = (uint64_t)nblocks * 128u;
    c1.u.h64.total = (uint64_t)nblocks * 128u;
    c0.u.h64.pos = 0;
    c1.u.h64.pos = 0;
    if (rem > 0) {
        sha512_update(&c0, data0 + nblocks * 128u, rem);
        sha512_update(&c1, data1 + nblocks * 128u, rem);
    }
    sha512_final(&c0, out0);
    sha512_final(&c1, out1);
}
