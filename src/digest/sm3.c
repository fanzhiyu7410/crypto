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

CL_INLINE uint32_t sm3_ff(uint32_t x, uint32_t y, uint32_t z, int j)
{
    return (j < 16) ? (x ^ y ^ z) : ((x & y) | (x & z) | (y & z));
}

CL_INLINE uint32_t sm3_gg(uint32_t x, uint32_t y, uint32_t z, int j)
{
    return (j < 16) ? (x ^ y ^ z) : ((x & y) | (~x & z));
}

static void sm3_compress(uint32_t v[8], const uint8_t block[64])
{
    uint32_t w[68];
    uint32_t w1[64];
    uint32_t a, b, c, d, e, f, g, h;
    int j;

    for (j = 0; j < 16; j++)
        w[j] = cl_load_be32(block + j * 4);
    for (j = 16; j < 68; j++) {
        uint32_t x = w[j - 16] ^ w[j - 9] ^ cl_rotl32(w[j - 3], 15);
        w[j] = sm3_p1(x) ^ cl_rotl32(w[j - 13], 7) ^ w[j - 6];
    }
    for (j = 0; j < 64; j++)
        w1[j] = w[j] ^ w[j + 4];

    a = v[0]; b = v[1]; c = v[2]; d = v[3];
    e = v[4]; f = v[5]; g = v[6]; h = v[7];

    for (j = 0; j < 64; j++) {
        uint32_t t = (j < 16) ? 0x79cc4519u : 0x7a879d8au;
        uint32_t a12 = cl_rotl32(a, 12);
        uint32_t ss1 = cl_rotl32(a12 + e + cl_rotl32(t, (unsigned)j & 31u), 7);
        uint32_t ss2 = ss1 ^ a12;
        uint32_t tt1 = sm3_ff(a, b, c, j) + d + ss2 + w1[j];
        uint32_t tt2 = sm3_gg(e, f, g, j) + h + ss1 + w[j];

        d = c;
        c = cl_rotl32(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = cl_rotl32(f, 19);
        f = e;
        e = sm3_p0(tt2);
    }

    v[0] ^= a; v[1] ^= b; v[2] ^= c; v[3] ^= d;
    v[4] ^= e; v[5] ^= f; v[6] ^= g; v[7] ^= h;
}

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

    while (len >= 64) {
        sm3_compress(ctx->u.sm3.v, data);
        data += 64;
        len -= 64;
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
