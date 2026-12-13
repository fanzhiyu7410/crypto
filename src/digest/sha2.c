#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const uint64_t K512[80] = {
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

#define SHA256_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define SHA256_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA256_S0(x) \
    (cl_rotr32((x), 2) ^ cl_rotr32((x), 13) ^ cl_rotr32((x), 22))
#define SHA256_S1(x) \
    (cl_rotr32((x), 6) ^ cl_rotr32((x), 11) ^ cl_rotr32((x), 25))
#define SHA256_G0(x) \
    (cl_rotr32((x), 7) ^ cl_rotr32((x), 18) ^ ((x) >> 3))
#define SHA256_G1(x) \
    (cl_rotr32((x), 17) ^ cl_rotr32((x), 19) ^ ((x) >> 10))

/* 仅改 d/h，下一轮用参数换名完成寄存器轮转 */
#define SHA256_RND(i, a, b, c, d, e, f, g, h)                                  \
    do {                                                                       \
        uint32_t t1_ = (h) + SHA256_S1(e) + SHA256_CH(e, f, g) + K256[(i)] +   \
                       w[(i)];                                                 \
        uint32_t t2_ = SHA256_S0(a) + SHA256_MAJ(a, b, c);                     \
        (d) += t1_;                                                            \
        (h) = t1_ + t2_;                                                       \
    } while (0)

#define SHA256_BLK(i0, a, b, c, d, e, f, g, h)                                 \
    do {                                                                       \
        SHA256_RND((i0) + 0, a, b, c, d, e, f, g, h);                          \
        SHA256_RND((i0) + 1, h, a, b, c, d, e, f, g);                          \
        SHA256_RND((i0) + 2, g, h, a, b, c, d, e, f);                          \
        SHA256_RND((i0) + 3, f, g, h, a, b, c, d, e);                          \
        SHA256_RND((i0) + 4, e, f, g, h, a, b, c, d);                          \
        SHA256_RND((i0) + 5, d, e, f, g, h, a, b, c);                          \
        SHA256_RND((i0) + 6, c, d, e, f, g, h, a, b);                          \
        SHA256_RND((i0) + 7, b, c, d, e, f, g, h, a);                          \
        SHA256_RND((i0) + 8, a, b, c, d, e, f, g, h);                          \
        SHA256_RND((i0) + 9, h, a, b, c, d, e, f, g);                          \
        SHA256_RND((i0) + 10, g, h, a, b, c, d, e, f);                         \
        SHA256_RND((i0) + 11, f, g, h, a, b, c, d, e);                         \
        SHA256_RND((i0) + 12, e, f, g, h, a, b, c, d);                         \
        SHA256_RND((i0) + 13, d, e, f, g, h, a, b, c);                         \
        SHA256_RND((i0) + 14, c, d, e, f, g, h, a, b);                         \
        SHA256_RND((i0) + 15, b, c, d, e, f, g, h, a);                         \
    } while (0)

/* 环形 w[16] + 链式多块：压栈流量，aarch64 软路径更友好 */
#define SHA256_WSCH(i)                                                         \
    do {                                                                       \
        w[(i) & 15] = SHA256_G1(w[((i) - 2) & 15]) + w[((i) - 7) & 15] +       \
                      SHA256_G0(w[((i) - 15) & 15]) + w[((i) - 16) & 15];      \
    } while (0)

#define SHA256_RNDW(i, a, b, c, d, e, f, g, h)                                 \
    do {                                                                       \
        uint32_t t1_ = (h) + SHA256_S1(e) + SHA256_CH(e, f, g) + K256[(i)] +   \
                       w[(i) & 15];                                            \
        uint32_t t2_ = SHA256_S0(a) + SHA256_MAJ(a, b, c);                     \
        (d) += t1_;                                                            \
        (h) = t1_ + t2_;                                                       \
    } while (0)

#define SHA256_RND_SCH(i, a, b, c, d, e, f, g, h)                              \
    do {                                                                       \
        SHA256_WSCH(i);                                                        \
        SHA256_RNDW(i, a, b, c, d, e, f, g, h);                                \
    } while (0)

static void sha256_transform_soft(uint32_t state[8], const uint8_t *data,
                                  size_t blocks)
{
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], hh = state[7];
    size_t bi;

    for (bi = 0; bi < blocks; bi++, data += 64) {
        uint32_t w[16];
        uint32_t a0 = a, b0 = b, c0 = c, d0 = d;
        uint32_t e0 = e, f0 = f, g0 = g, h0 = hh;
        int i;

        for (i = 0; i < 16; i++)
            w[i] = cl_load_be32(data + i * 4);

        for (i = 0; i < 16; i += 8) {
            SHA256_RNDW(i + 0, a, b, c, d, e, f, g, hh);
            SHA256_RNDW(i + 1, hh, a, b, c, d, e, f, g);
            SHA256_RNDW(i + 2, g, hh, a, b, c, d, e, f);
            SHA256_RNDW(i + 3, f, g, hh, a, b, c, d, e);
            SHA256_RNDW(i + 4, e, f, g, hh, a, b, c, d);
            SHA256_RNDW(i + 5, d, e, f, g, hh, a, b, c);
            SHA256_RNDW(i + 6, c, d, e, f, g, hh, a, b);
            SHA256_RNDW(i + 7, b, c, d, e, f, g, hh, a);
        }
        for (; i < 64; i += 8) {
            SHA256_RND_SCH(i + 0, a, b, c, d, e, f, g, hh);
            SHA256_RND_SCH(i + 1, hh, a, b, c, d, e, f, g);
            SHA256_RND_SCH(i + 2, g, hh, a, b, c, d, e, f);
            SHA256_RND_SCH(i + 3, f, g, hh, a, b, c, d, e);
            SHA256_RND_SCH(i + 4, e, f, g, hh, a, b, c, d);
            SHA256_RND_SCH(i + 5, d, e, f, g, hh, a, b, c);
            SHA256_RND_SCH(i + 6, c, d, e, f, g, hh, a, b);
            SHA256_RND_SCH(i + 7, b, c, d, e, f, g, hh, a);
        }

        a += a0;
        b += b0;
        c += c0;
        d += d0;
        e += e0;
        f += f0;
        g += g0;
        hh += h0;
    }

    state[0] = a;
    state[1] = b;
    state[2] = c;
    state[3] = d;
    state[4] = e;
    state[5] = f;
    state[6] = g;
    state[7] = hh;
}

static void sha256_compress_soft(uint32_t h[8], const uint8_t block[64])
{
    sha256_transform_soft(h, block, 1);
}

static void sha256_compress(uint32_t h[8], const uint8_t block[64])
{
    if (cl_sha256_compress_hw(h, block))
        return;
    sha256_compress_soft(h, block);
}

#undef SHA256_RND_SCH
#undef SHA256_RNDW
#undef SHA256_WSCH
#undef SHA256_BLK
#undef SHA256_RND
#undef SHA256_CH
#undef SHA256_MAJ
#undef SHA256_S0
#undef SHA256_S1
#undef SHA256_G0
#undef SHA256_G1

#define SHA512_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define SHA512_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define SHA512_S0(x) \
    (cl_rotr64((x), 28) ^ cl_rotr64((x), 34) ^ cl_rotr64((x), 39))
#define SHA512_S1(x) \
    (cl_rotr64((x), 14) ^ cl_rotr64((x), 18) ^ cl_rotr64((x), 41))
#define SHA512_G0(x) \
    (cl_rotr64((x), 1) ^ cl_rotr64((x), 8) ^ ((x) >> 7))
#define SHA512_G1(x) \
    (cl_rotr64((x), 19) ^ cl_rotr64((x), 61) ^ ((x) >> 6))

/* 环形 w[16]：少一半栈流量，aarch64 软路径更友好 */
#define SHA512_RND(i, a, b, c, d, e, f, g, h)                                  \
    do {                                                                       \
        uint64_t t1_ = (h) + SHA512_S1(e) + SHA512_CH(e, f, g) + K512[(i)] +   \
                       w[(i) & 15];                                            \
        uint64_t t2_ = SHA512_S0(a) + SHA512_MAJ(a, b, c);                     \
        (d) += t1_;                                                            \
        (h) = t1_ + t2_;                                                       \
    } while (0)

#define SHA512_WSCH(i)                                                         \
    do {                                                                       \
        w[(i) & 15] = SHA512_G1(w[((i) - 2) & 15]) + w[((i) - 7) & 15] +       \
                      SHA512_G0(w[((i) - 15) & 15]) + w[((i) - 16) & 15];      \
    } while (0)

#define SHA512_RND_SCH(i, a, b, c, d, e, f, g, h)                              \
    do {                                                                       \
        SHA512_WSCH(i);                                                        \
        SHA512_RND(i, a, b, c, d, e, f, g, h);                                 \
    } while (0)

static void sha512_transform_soft(uint64_t state[8], const uint8_t *data,
                                  size_t blocks)
{
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], hh = state[7];
    size_t bi;

    for (bi = 0; bi < blocks; bi++, data += 128) {
        uint64_t w[16];
        uint64_t a0 = a, b0 = b, c0 = c, d0 = d;
        uint64_t e0 = e, f0 = f, g0 = g, h0 = hh;
        int i;

        for (i = 0; i < 16; i++)
            w[i] = cl_load_be64(data + i * 8);

        for (i = 0; i < 16; i += 8) {
            SHA512_RND(i + 0, a, b, c, d, e, f, g, hh);
            SHA512_RND(i + 1, hh, a, b, c, d, e, f, g);
            SHA512_RND(i + 2, g, hh, a, b, c, d, e, f);
            SHA512_RND(i + 3, f, g, hh, a, b, c, d, e);
            SHA512_RND(i + 4, e, f, g, hh, a, b, c, d);
            SHA512_RND(i + 5, d, e, f, g, hh, a, b, c);
            SHA512_RND(i + 6, c, d, e, f, g, hh, a, b);
            SHA512_RND(i + 7, b, c, d, e, f, g, hh, a);
        }
        for (; i < 80; i += 8) {
            SHA512_RND_SCH(i + 0, a, b, c, d, e, f, g, hh);
            SHA512_RND_SCH(i + 1, hh, a, b, c, d, e, f, g);
            SHA512_RND_SCH(i + 2, g, hh, a, b, c, d, e, f);
            SHA512_RND_SCH(i + 3, f, g, hh, a, b, c, d, e);
            SHA512_RND_SCH(i + 4, e, f, g, hh, a, b, c, d);
            SHA512_RND_SCH(i + 5, d, e, f, g, hh, a, b, c);
            SHA512_RND_SCH(i + 6, c, d, e, f, g, hh, a, b);
            SHA512_RND_SCH(i + 7, b, c, d, e, f, g, hh, a);
        }

        a += a0;
        b += b0;
        c += c0;
        d += d0;
        e += e0;
        f += f0;
        g += g0;
        hh += h0;
    }

    state[0] = a;
    state[1] = b;
    state[2] = c;
    state[3] = d;
    state[4] = e;
    state[5] = f;
    state[6] = g;
    state[7] = hh;
}

static void sha512_compress_soft(uint64_t h[8], const uint8_t block[128])
{
    sha512_transform_soft(h, block, 1);
}

static void sha512_compress(uint64_t h[8], const uint8_t block[128])
{
    if (cl_sha512_compress_hw(h, block))
        return;
    sha512_compress_soft(h, block);
}

#undef SHA512_RND_SCH
#undef SHA512_WSCH
#undef SHA512_RND
#undef SHA512_CH
#undef SHA512_MAJ
#undef SHA512_S0
#undef SHA512_S1
#undef SHA512_G0
#undef SHA512_G1

void sha256_init(DigestCtx *ctx)
{
    static const uint32_t iv[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    memcpy(ctx->u.h32.h, iv, sizeof(iv));
    ctx->u.h32.total = 0;
    ctx->u.h32.pos = 0;
}

void sha224_init(DigestCtx *ctx)
{
    static const uint32_t iv[8] = {
        0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u,
        0xffc00b31u, 0x68581511u, 0x64f98fa7u, 0xbefa4fa4u
    };
    memcpy(ctx->u.h32.h, iv, sizeof(iv));
    ctx->u.h32.total = 0;
    ctx->u.h32.pos = 0;
}

void sha384_init(DigestCtx *ctx)
{
    static const uint64_t iv[8] = {
        0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
        0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL
    };
    memcpy(ctx->u.h64.h, iv, sizeof(iv));
    ctx->u.h64.total = 0;
    ctx->u.h64.pos = 0;
}

void sha512_init(DigestCtx *ctx)
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
        0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    memcpy(ctx->u.h64.h, iv, sizeof(iv));
    ctx->u.h64.total = 0;
    ctx->u.h64.pos = 0;
}

void sha512_224_init(DigestCtx *ctx)
{
    static const uint64_t iv[8] = {
        0x8c3d37c819544da2ULL, 0x73e1996689dcd4d6ULL, 0x1dfab7ae32ff9c82ULL,
        0x679dd514582f9fcfULL, 0x0f6d2b697bd44da8ULL, 0x77e36f7304c48942ULL,
        0x3f9d85a86a1d36c8ULL, 0x1112e6ad91d692a1ULL
    };
    memcpy(ctx->u.h64.h, iv, sizeof(iv));
    ctx->u.h64.total = 0;
    ctx->u.h64.pos = 0;
}

void sha512_256_init(DigestCtx *ctx)
{
    static const uint64_t iv[8] = {
        0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL, 0x2393b86b6f53b151ULL,
        0x963877195940eabdULL, 0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL,
        0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL
    };
    memcpy(ctx->u.h64.h, iv, sizeof(iv));
    ctx->u.h64.total = 0;
    ctx->u.h64.pos = 0;
}

void sha256_update(DigestCtx *ctx, const uint8_t *data, size_t len)
{
    size_t pos = ctx->u.h32.pos;

    if (len == 0)
        return;

    ctx->u.h32.total += (uint64_t)len;

    if (pos > 0) {
        size_t need = 64 - pos;
        if (len < need) {
            memcpy(ctx->u.h32.buf + pos, data, len);
            ctx->u.h32.pos = pos + len;
            return;
        }
        memcpy(ctx->u.h32.buf + pos, data, need);
        sha256_compress(ctx->u.h32.h, ctx->u.h32.buf);
        data += need;
        len -= need;
    }

    if (len >= 64) {
        size_t done = cl_sha256_update_hw(ctx->u.h32.h, data, len);
        if (done > 0) {
            data += done;
            len -= done;
        } else {
            size_t blocks = len / 64u;
            sha256_transform_soft(ctx->u.h32.h, data, blocks);
            data += blocks * 64u;
            len -= blocks * 64u;
        }
    }

    if (len > 0)
        memcpy(ctx->u.h32.buf, data, len);
    ctx->u.h32.pos = len;
}

void sha256_final(DigestCtx *ctx, uint8_t *out)
{
    uint8_t *buf = ctx->u.h32.buf;
    size_t pos = ctx->u.h32.pos;
    uint64_t bits = ctx->u.h32.total * 8u;
    int i;

    buf[pos++] = 0x80;
    if (pos > 56) {
        memset(buf + pos, 0, 64 - pos);
        sha256_compress(ctx->u.h32.h, buf);
        pos = 0;
    }
    memset(buf + pos, 0, 56 - pos);
    cl_store_be64(buf + 56, bits);
    sha256_compress(ctx->u.h32.h, buf);

    for (i = 0; i < 8; i++)
        cl_store_be32(out + i * 4, ctx->u.h32.h[i]);

    cl_secure_zero(ctx, sizeof(*ctx));
}

void sha512_update(DigestCtx *ctx, const uint8_t *data, size_t len)
{
    size_t pos = ctx->u.h64.pos;

    if (len == 0)
        return;

    ctx->u.h64.total += (uint64_t)len;

    if (pos > 0) {
        size_t need = 128 - pos;
        if (len < need) {
            memcpy(ctx->u.h64.buf + pos, data, len);
            ctx->u.h64.pos = pos + len;
            return;
        }
        memcpy(ctx->u.h64.buf + pos, data, need);
        sha512_compress(ctx->u.h64.h, ctx->u.h64.buf);
        data += need;
        len -= need;
    }

    if (len >= 128) {
        size_t done = cl_sha512_update_hw(ctx->u.h64.h, data, len);
        if (done > 0) {
            data += done;
            len -= done;
        } else {
            size_t blocks = len / 128u;

            sha512_transform_soft(ctx->u.h64.h, data, blocks);
            data += blocks * 128u;
            len -= blocks * 128u;
        }
    }

    if (len > 0)
        memcpy(ctx->u.h64.buf, data, len);
    ctx->u.h64.pos = len;
}

void sha512_final(DigestCtx *ctx, uint8_t *out)
{
    uint8_t *buf = ctx->u.h64.buf;
    size_t pos = ctx->u.h64.pos;
    uint64_t total = ctx->u.h64.total;
    int i;

    buf[pos++] = 0x80;
    if (pos > 112) {
        memset(buf + pos, 0, 128 - pos);
        sha512_compress(ctx->u.h64.h, buf);
        pos = 0;
    }
    memset(buf + pos, 0, 112 - pos);
    cl_store_be64(buf + 112, total >> 61);
    cl_store_be64(buf + 120, total << 3);
    sha512_compress(ctx->u.h64.h, buf);

    for (i = 0; i < 8; i++)
        cl_store_be64(out + i * 8, ctx->u.h64.h[i]);

    cl_secure_zero(ctx, sizeof(*ctx));
}
