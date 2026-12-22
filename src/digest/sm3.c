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

/*
 * 1 类布尔函数写成两个不相交位集之和，并入加法链：两项各自独立进加法器，
 * 比先合成布尔值再加少一级依赖。
 */
#define SM3_FF_ADD0(x, y, z) ((x) ^ (y) ^ (z))
#define SM3_GG_ADD0(x, y, z) ((x) ^ (y) ^ (z))
#define SM3_FF_ADD1(x, y, z) ((x) & (y)) + (((x) ^ (y)) & (z))
#define SM3_GG_ADD1(x, y, z) ((x) & (y)) + (~(x) & (z))

/* 就地换名：B、F 旋转，D、H 写入新值，由调用处轮换实参 */
#define SM3_RND(t, a, b, c, d, e, f, g, h, j, wi, wj)                          \
    do {                                                                       \
        uint32_t a12_ = cl_rotl32((a), 12);                                    \
        uint32_t ss1_ = cl_rotl32(a12_ + ((e) + SM3_TJ[(j)]), 7);              \
        (d) += (wi) ^ (wj);                                                    \
        (h) += (wi);                                                           \
        (d) += SM3_FF_ADD##t(a, b, c);                                         \
        (h) += SM3_GG_ADD##t(e, f, g);                                         \
        (d) += ss1_ ^ a12_;                                                    \
        (h) += ss1_;                                                           \
        (b) = cl_rotl32((b), 9);                                               \
        (f) = cl_rotl32((f), 19);                                              \
        (h) = sm3_p0(h);                                                       \
    } while (0)

/* W[n] = P1(W[n-16]^W[n-9]^rotl(W[n-3],15)) ^ rotl(W[n-13],7) ^ W[n-6] */
#define SM3_EXP(w0, w7, w13, w3, w10)                                          \
    do {                                                                       \
        uint32_t x_ = (w0) ^ (w7) ^ cl_rotl32((w13), 15);                      \
        (w0) = sm3_p1(x_) ^ cl_rotl32((w3), 7) ^ (w10);                        \
    } while (0)

/* 消息扩展滚动 16 字，与轮函数交织，不落 68 字数组 */
static void sm3_transform_soft(uint32_t state[8], const uint8_t *data,
                               size_t blocks)
{
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (; blocks > 0; blocks--, data += 64) {
        const uint32_t a0 = a, b0 = b, c0 = c, d0 = d;
        const uint32_t e0 = e, f0 = f, g0 = g, h0 = h;
        uint32_t w0 = cl_load_be32(data + 0);
        uint32_t w1 = cl_load_be32(data + 4);
        uint32_t w2 = cl_load_be32(data + 8);
        uint32_t w3 = cl_load_be32(data + 12);
        uint32_t w4 = cl_load_be32(data + 16);
        uint32_t w5 = cl_load_be32(data + 20);
        uint32_t w6 = cl_load_be32(data + 24);
        uint32_t w7 = cl_load_be32(data + 28);
        uint32_t w8 = cl_load_be32(data + 32);
        uint32_t w9 = cl_load_be32(data + 36);
        uint32_t w10 = cl_load_be32(data + 40);
        uint32_t w11 = cl_load_be32(data + 44);
        uint32_t w12 = cl_load_be32(data + 48);
        uint32_t w13 = cl_load_be32(data + 52);
        uint32_t w14 = cl_load_be32(data + 56);
        uint32_t w15 = cl_load_be32(data + 60);

        SM3_RND(0, a, b, c, d, e, f, g, h, 0, w0, w4);
        SM3_RND(0, d, a, b, c, h, e, f, g, 1, w1, w5);
        SM3_RND(0, c, d, a, b, g, h, e, f, 2, w2, w6);
        SM3_RND(0, b, c, d, a, f, g, h, e, 3, w3, w7);
        SM3_RND(0, a, b, c, d, e, f, g, h, 4, w4, w8);
        SM3_RND(0, d, a, b, c, h, e, f, g, 5, w5, w9);
        SM3_RND(0, c, d, a, b, g, h, e, f, 6, w6, w10);
        SM3_RND(0, b, c, d, a, f, g, h, e, 7, w7, w11);
        SM3_RND(0, a, b, c, d, e, f, g, h, 8, w8, w12);
        SM3_RND(0, d, a, b, c, h, e, f, g, 9, w9, w13);
        SM3_RND(0, c, d, a, b, g, h, e, f, 10, w10, w14);
        SM3_RND(0, b, c, d, a, f, g, h, e, 11, w11, w15);
        SM3_EXP(w0, w7, w13, w3, w10);
        SM3_RND(0, a, b, c, d, e, f, g, h, 12, w12, w0);
        SM3_EXP(w1, w8, w14, w4, w11);
        SM3_RND(0, d, a, b, c, h, e, f, g, 13, w13, w1);
        SM3_EXP(w2, w9, w15, w5, w12);
        SM3_RND(0, c, d, a, b, g, h, e, f, 14, w14, w2);
        SM3_EXP(w3, w10, w0, w6, w13);
        SM3_RND(0, b, c, d, a, f, g, h, e, 15, w15, w3);
        SM3_EXP(w4, w11, w1, w7, w14);
        SM3_RND(1, a, b, c, d, e, f, g, h, 16, w0, w4);
        SM3_EXP(w5, w12, w2, w8, w15);
        SM3_RND(1, d, a, b, c, h, e, f, g, 17, w1, w5);
        SM3_EXP(w6, w13, w3, w9, w0);
        SM3_RND(1, c, d, a, b, g, h, e, f, 18, w2, w6);
        SM3_EXP(w7, w14, w4, w10, w1);
        SM3_RND(1, b, c, d, a, f, g, h, e, 19, w3, w7);
        SM3_EXP(w8, w15, w5, w11, w2);
        SM3_RND(1, a, b, c, d, e, f, g, h, 20, w4, w8);
        SM3_EXP(w9, w0, w6, w12, w3);
        SM3_RND(1, d, a, b, c, h, e, f, g, 21, w5, w9);
        SM3_EXP(w10, w1, w7, w13, w4);
        SM3_RND(1, c, d, a, b, g, h, e, f, 22, w6, w10);
        SM3_EXP(w11, w2, w8, w14, w5);
        SM3_RND(1, b, c, d, a, f, g, h, e, 23, w7, w11);
        SM3_EXP(w12, w3, w9, w15, w6);
        SM3_RND(1, a, b, c, d, e, f, g, h, 24, w8, w12);
        SM3_EXP(w13, w4, w10, w0, w7);
        SM3_RND(1, d, a, b, c, h, e, f, g, 25, w9, w13);
        SM3_EXP(w14, w5, w11, w1, w8);
        SM3_RND(1, c, d, a, b, g, h, e, f, 26, w10, w14);
        SM3_EXP(w15, w6, w12, w2, w9);
        SM3_RND(1, b, c, d, a, f, g, h, e, 27, w11, w15);
        SM3_EXP(w0, w7, w13, w3, w10);
        SM3_RND(1, a, b, c, d, e, f, g, h, 28, w12, w0);
        SM3_EXP(w1, w8, w14, w4, w11);
        SM3_RND(1, d, a, b, c, h, e, f, g, 29, w13, w1);
        SM3_EXP(w2, w9, w15, w5, w12);
        SM3_RND(1, c, d, a, b, g, h, e, f, 30, w14, w2);
        SM3_EXP(w3, w10, w0, w6, w13);
        SM3_RND(1, b, c, d, a, f, g, h, e, 31, w15, w3);
        SM3_EXP(w4, w11, w1, w7, w14);
        SM3_RND(1, a, b, c, d, e, f, g, h, 32, w0, w4);
        SM3_EXP(w5, w12, w2, w8, w15);
        SM3_RND(1, d, a, b, c, h, e, f, g, 33, w1, w5);
        SM3_EXP(w6, w13, w3, w9, w0);
        SM3_RND(1, c, d, a, b, g, h, e, f, 34, w2, w6);
        SM3_EXP(w7, w14, w4, w10, w1);
        SM3_RND(1, b, c, d, a, f, g, h, e, 35, w3, w7);
        SM3_EXP(w8, w15, w5, w11, w2);
        SM3_RND(1, a, b, c, d, e, f, g, h, 36, w4, w8);
        SM3_EXP(w9, w0, w6, w12, w3);
        SM3_RND(1, d, a, b, c, h, e, f, g, 37, w5, w9);
        SM3_EXP(w10, w1, w7, w13, w4);
        SM3_RND(1, c, d, a, b, g, h, e, f, 38, w6, w10);
        SM3_EXP(w11, w2, w8, w14, w5);
        SM3_RND(1, b, c, d, a, f, g, h, e, 39, w7, w11);
        SM3_EXP(w12, w3, w9, w15, w6);
        SM3_RND(1, a, b, c, d, e, f, g, h, 40, w8, w12);
        SM3_EXP(w13, w4, w10, w0, w7);
        SM3_RND(1, d, a, b, c, h, e, f, g, 41, w9, w13);
        SM3_EXP(w14, w5, w11, w1, w8);
        SM3_RND(1, c, d, a, b, g, h, e, f, 42, w10, w14);
        SM3_EXP(w15, w6, w12, w2, w9);
        SM3_RND(1, b, c, d, a, f, g, h, e, 43, w11, w15);
        SM3_EXP(w0, w7, w13, w3, w10);
        SM3_RND(1, a, b, c, d, e, f, g, h, 44, w12, w0);
        SM3_EXP(w1, w8, w14, w4, w11);
        SM3_RND(1, d, a, b, c, h, e, f, g, 45, w13, w1);
        SM3_EXP(w2, w9, w15, w5, w12);
        SM3_RND(1, c, d, a, b, g, h, e, f, 46, w14, w2);
        SM3_EXP(w3, w10, w0, w6, w13);
        SM3_RND(1, b, c, d, a, f, g, h, e, 47, w15, w3);
        SM3_EXP(w4, w11, w1, w7, w14);
        SM3_RND(1, a, b, c, d, e, f, g, h, 48, w0, w4);
        SM3_EXP(w5, w12, w2, w8, w15);
        SM3_RND(1, d, a, b, c, h, e, f, g, 49, w1, w5);
        SM3_EXP(w6, w13, w3, w9, w0);
        SM3_RND(1, c, d, a, b, g, h, e, f, 50, w2, w6);
        SM3_EXP(w7, w14, w4, w10, w1);
        SM3_RND(1, b, c, d, a, f, g, h, e, 51, w3, w7);
        SM3_EXP(w8, w15, w5, w11, w2);
        SM3_RND(1, a, b, c, d, e, f, g, h, 52, w4, w8);
        SM3_EXP(w9, w0, w6, w12, w3);
        SM3_RND(1, d, a, b, c, h, e, f, g, 53, w5, w9);
        SM3_EXP(w10, w1, w7, w13, w4);
        SM3_RND(1, c, d, a, b, g, h, e, f, 54, w6, w10);
        SM3_EXP(w11, w2, w8, w14, w5);
        SM3_RND(1, b, c, d, a, f, g, h, e, 55, w7, w11);
        SM3_EXP(w12, w3, w9, w15, w6);
        SM3_RND(1, a, b, c, d, e, f, g, h, 56, w8, w12);
        SM3_EXP(w13, w4, w10, w0, w7);
        SM3_RND(1, d, a, b, c, h, e, f, g, 57, w9, w13);
        SM3_EXP(w14, w5, w11, w1, w8);
        SM3_RND(1, c, d, a, b, g, h, e, f, 58, w10, w14);
        SM3_EXP(w15, w6, w12, w2, w9);
        SM3_RND(1, b, c, d, a, f, g, h, e, 59, w11, w15);
        SM3_EXP(w0, w7, w13, w3, w10);
        SM3_RND(1, a, b, c, d, e, f, g, h, 60, w12, w0);
        SM3_EXP(w1, w8, w14, w4, w11);
        SM3_RND(1, d, a, b, c, h, e, f, g, 61, w13, w1);
        SM3_EXP(w2, w9, w15, w5, w12);
        SM3_RND(1, c, d, a, b, g, h, e, f, 62, w14, w2);
        SM3_EXP(w3, w10, w0, w6, w13);
        SM3_RND(1, b, c, d, a, f, g, h, e, 63, w15, w3);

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

#undef SM3_RND
#undef SM3_EXP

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
