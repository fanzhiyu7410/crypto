#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

CL_INLINE uint32_t sm3_p0(uint32_t x)
{
    return x ^ cl_rotl32(x, 9) ^ cl_rotl32(x, 17);
}

CL_INLINE uint32_t sm3_p1(uint32_t x)
{
    return x ^ cl_rotl32(x, 15) ^ cl_rotl32(x, 23);
}

/* 预计算 Tj <<< j，避免每轮旋转常量 */
static const uint32_t SM3_TJ[64] = {
    0x79cc4519u, 0xf3988a32u, 0xe7311465u, 0xce6228cbu,
    0x9cc45197u, 0x3988a32fu, 0x7311465eu, 0xe6228cbcu,
    0xcc451979u, 0x988a32f3u, 0x311465e7u, 0x6228cbceu,
    0xc451979cu, 0x88a32f39u, 0x11465e73u, 0x228cbce6u,
    0x9d8a7a87u, 0x3b14f50fu, 0x7629ea1eu, 0xec53d43cu,
    0xd8a7a879u, 0xb14f50f3u, 0x629ea1e7u, 0xc53d43ceu,
    0x8a7a879du, 0x14f50f3bu, 0x29ea1e76u, 0x53d43cecu,
    0xa7a879d8u, 0x4f50f3b1u, 0x9ea1e762u, 0x3d43cec5u,
    0x7a879d8au, 0xf50f3b14u, 0xea1e7629u, 0xd43cec53u,
    0xa879d8a7u, 0x50f3b14fu, 0xa1e7629eu, 0x43cec53du,
    0x879d8a7au, 0x0f3b14f5u, 0x1e7629eau, 0x3cec53d4u,
    0x79d8a7a8u, 0xf3b14f50u, 0xe7629ea1u, 0xcec53d43u,
    0x9d8a7a87u, 0x3b14f50fu, 0x7629ea1eu, 0xec53d43cu,
    0xd8a7a879u, 0xb14f50f3u, 0x629ea1e7u, 0xc53d43ceu,
    0x8a7a879du, 0x14f50f3bu, 0x29ea1e76u, 0x53d43cecu,
    0xa7a879d8u, 0x4f50f3b1u, 0x9ea1e762u, 0x3d43cec5u
};

#define SM3_FF0(x, y, z) ((x) ^ (y) ^ (z))
#define SM3_FF1(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define SM3_GG0(x, y, z) ((x) ^ (y) ^ (z))
#define SM3_GG1(x, y, z) (((x) & (y)) | (~(x) & (z)))

/* w1 现算：w[j]^w[j+4]，去掉第二遍扫描；w[68] 全展开利于 aarch64 流水 */
#define SM3_RND0(a, b, c, d, e, f, g, h, j)                                    \
    do {                                                                       \
        uint32_t a12_ = cl_rotl32((a), 12);                                    \
        uint32_t ss1_ = cl_rotl32(a12_ + (e) + SM3_TJ[(j)], 7);                \
        uint32_t ss2_ = ss1_ ^ a12_;                                           \
        uint32_t tt1_ =                                                        \
            SM3_FF0((a), (b), (c)) + (d) + ss2_ + (w[(j)] ^ w[(j) + 4]);      \
        uint32_t tt2_ = SM3_GG0((e), (f), (g)) + (h) + ss1_ + w[(j)];          \
        (d) = (c);                                                             \
        (c) = cl_rotl32((b), 9);                                               \
        (b) = (a);                                                             \
        (a) = tt1_;                                                            \
        (h) = (g);                                                             \
        (g) = cl_rotl32((f), 19);                                              \
        (f) = (e);                                                             \
        (e) = sm3_p0(tt2_);                                                    \
    } while (0)

#define SM3_RND1(a, b, c, d, e, f, g, h, j)                                    \
    do {                                                                       \
        uint32_t a12_ = cl_rotl32((a), 12);                                    \
        uint32_t ss1_ = cl_rotl32(a12_ + (e) + SM3_TJ[(j)], 7);                \
        uint32_t ss2_ = ss1_ ^ a12_;                                           \
        uint32_t tt1_ =                                                        \
            SM3_FF1((a), (b), (c)) + (d) + ss2_ + (w[(j)] ^ w[(j) + 4]);      \
        uint32_t tt2_ = SM3_GG1((e), (f), (g)) + (h) + ss1_ + w[(j)];          \
        (d) = (c);                                                             \
        (c) = cl_rotl32((b), 9);                                               \
        (b) = (a);                                                             \
        (a) = tt1_;                                                            \
        (h) = (g);                                                             \
        (g) = cl_rotl32((f), 19);                                              \
        (f) = (e);                                                             \
        (e) = sm3_p0(tt2_);                                                    \
    } while (0)

/* 多块时 a..h 常驻寄存器，少每块读写 state（对齐 sha256_transform_soft） */
static void sm3_transform_soft(uint32_t state[8], const uint8_t *data,
                               size_t blocks)
{
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    size_t bi;

    for (bi = 0; bi < blocks; bi++, data += 64) {
        uint32_t w[68];
        uint32_t a0 = a, b0 = b, c0 = c, d0 = d;
        uint32_t e0 = e, f0 = f, g0 = g, h0 = h;
        int j;

        for (j = 0; j < 16; j++)
            w[j] = cl_load_be32(data + j * 4);
        for (j = 16; j < 68; j++) {
            uint32_t x = w[j - 16] ^ w[j - 9] ^ cl_rotl32(w[j - 3], 15);
            w[j] = sm3_p1(x) ^ cl_rotl32(w[j - 13], 7) ^ w[j - 6];
        }

        for (j = 0; j < 16; j += 4) {
            SM3_RND0(a, b, c, d, e, f, g, h, j + 0);
            SM3_RND0(a, b, c, d, e, f, g, h, j + 1);
            SM3_RND0(a, b, c, d, e, f, g, h, j + 2);
            SM3_RND0(a, b, c, d, e, f, g, h, j + 3);
        }
        for (j = 16; j < 64; j += 4) {
            SM3_RND1(a, b, c, d, e, f, g, h, j + 0);
            SM3_RND1(a, b, c, d, e, f, g, h, j + 1);
            SM3_RND1(a, b, c, d, e, f, g, h, j + 2);
            SM3_RND1(a, b, c, d, e, f, g, h, j + 3);
        }

        a ^= a0;
        b ^= b0;
        c ^= c0;
        d ^= d0;
        e ^= e0;
        f ^= f0;
        g ^= g0;
        h ^= h0;
    }

    state[0] = a;
    state[1] = b;
    state[2] = c;
    state[3] = d;
    state[4] = e;
    state[5] = f;
    state[6] = g;
    state[7] = h;
}

static void sm3_compress_soft(uint32_t v[8], const uint8_t block[64])
{
    sm3_transform_soft(v, block, 1);
}

static void sm3_compress(uint32_t v[8], const uint8_t block[64])
{
    if (cl_sm3_compress_hw(v, block))
        return;
    sm3_compress_soft(v, block);
}

#undef SM3_RND0
#undef SM3_RND1
#undef SM3_FF0
#undef SM3_FF1
#undef SM3_GG0
#undef SM3_GG1

void sm3_init(DigestCtx *ctx)
{
    static const uint32_t iv[8] = {
        0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u,
        0xa96f30bcu, 0x163138aau, 0xe38dee4du, 0xb0fb0e4eu
    };
    memcpy(ctx->u.sm3.v, iv, sizeof(iv));
    ctx->u.sm3.total = 0;
    ctx->u.sm3.pos = 0;
}

void sm3_update(DigestCtx *ctx, const uint8_t *data, size_t len)
{
    size_t pos = ctx->u.sm3.pos;

    if (len == 0)
        return;

    ctx->u.sm3.total += (uint64_t)len;

    if (pos > 0) {
        size_t need = 64 - pos;
        if (len < need) {
            memcpy(ctx->u.sm3.buf + pos, data, len);
            ctx->u.sm3.pos = pos + len;
            return;
        }
        memcpy(ctx->u.sm3.buf + pos, data, need);
        sm3_compress(ctx->u.sm3.v, ctx->u.sm3.buf);
        data += need;
        len -= need;
    }

    if (len >= 64) {
        size_t done = cl_sm3_update_hw(ctx->u.sm3.v, data, len);
        if (done > 0) {
            data += done;
            len -= done;
        } else {
            size_t blocks = len / 64u;

            sm3_transform_soft(ctx->u.sm3.v, data, blocks);
            data += blocks * 64u;
            len -= blocks * 64u;
        }
    }

    if (len > 0)
        memcpy(ctx->u.sm3.buf, data, len);
    ctx->u.sm3.pos = len;
}

void sm3_final(DigestCtx *ctx, uint8_t *out)
{
    uint8_t *buf = ctx->u.sm3.buf;
    size_t pos = ctx->u.sm3.pos;
    uint64_t bits = ctx->u.sm3.total * 8u;
    int i;

    buf[pos++] = 0x80;
    if (pos > 56) {
        memset(buf + pos, 0, 64 - pos);
        sm3_compress(ctx->u.sm3.v, buf);
        pos = 0;
    }
    memset(buf + pos, 0, 56 - pos);
    cl_store_be64(buf + 56, bits);
    sm3_compress(ctx->u.sm3.v, buf);

    for (i = 0; i < 8; i++)
        cl_store_be32(out + i * 4, ctx->u.sm3.v[i]);

    cl_secure_zero(ctx, sizeof(*ctx));
}
