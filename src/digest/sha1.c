#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

static void sha1_compress(uint32_t h[5], const uint8_t block[64])
{
    uint32_t w[80];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    int i;

    for (i = 0; i < 16; i++)
        w[i] = cl_load_be32(block + i * 4);
    for (i = 16; i < 80; i++)
        w[i] = cl_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    for (i = 0; i < 80; i++) {
        uint32_t f, k, tmp;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        tmp = cl_rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = cl_rotl32(b, 30);
        b = a;
        a = tmp;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

void sha1_init(DigestCtx *ctx)
{
    ctx->u.h160.h[0] = 0x67452301u;
    ctx->u.h160.h[1] = 0xefcdab89u;
    ctx->u.h160.h[2] = 0x98badcfeu;
    ctx->u.h160.h[3] = 0x10325476u;
    ctx->u.h160.h[4] = 0xc3d2e1f0u;
    ctx->u.h160.total = 0;
    ctx->u.h160.pos = 0;
}

void sha1_update(DigestCtx *ctx, const uint8_t *data, size_t len)
{
    size_t pos = ctx->u.h160.pos;

    if (len == 0)
        return;

    ctx->u.h160.total += (uint64_t)len;

    if (pos > 0) {
        size_t need = 64 - pos;
        if (len < need) {
            memcpy(ctx->u.h160.buf + pos, data, len);
            ctx->u.h160.pos = pos + len;
            return;
        }
        memcpy(ctx->u.h160.buf + pos, data, need);
        sha1_compress(ctx->u.h160.h, ctx->u.h160.buf);
        data += need;
        len -= need;
    }

    while (len >= 64) {
        sha1_compress(ctx->u.h160.h, data);
        data += 64;
        len -= 64;
    }

    if (len > 0)
        memcpy(ctx->u.h160.buf, data, len);
    ctx->u.h160.pos = len;
}

void sha1_final(DigestCtx *ctx, uint8_t *out)
{
    uint8_t *buf = ctx->u.h160.buf;
    size_t pos = ctx->u.h160.pos;
    uint64_t bits = ctx->u.h160.total * 8u;
    int i;

    buf[pos++] = 0x80;
    if (pos > 56) {
        memset(buf + pos, 0, 64 - pos);
        sha1_compress(ctx->u.h160.h, buf);
        pos = 0;
    }
    memset(buf + pos, 0, 56 - pos);
    cl_store_be64(buf + 56, bits);
    sha1_compress(ctx->u.h160.h, buf);

    for (i = 0; i < 5; i++)
        cl_store_be32(out + i * 4, ctx->u.h160.h[i]);

    cl_secure_zero(ctx, sizeof(*ctx));
}
