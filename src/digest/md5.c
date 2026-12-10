#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

static const uint32_t MD5_K[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
    0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
    0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
    0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
    0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
    0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
    0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
    0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
    0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
    0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
    0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
    0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
};

static const uint8_t MD5_S[64] = {
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
};

static void md5_compress(uint32_t h[4], const uint8_t block[64])
{
    uint32_t m[16];
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
    int i;

    for (i = 0; i < 16; i++)
        m[i] = cl_load_le32(block + i * 4);

    for (i = 0; i < 64; i++) {
        uint32_t f, g, tmp;
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = (uint32_t)i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (uint32_t)(5 * i + 1) & 15u;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (uint32_t)(3 * i + 5) & 15u;
        } else {
            f = c ^ (b | ~d);
            g = (uint32_t)(7 * i) & 15u;
        }
        tmp = d;
        d = c;
        c = b;
        b = b + cl_rotl32(a + f + MD5_K[i] + m[g], MD5_S[i]);
        a = tmp;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
}

void md5_init(DigestCtx *ctx)
{
    ctx->u.h128.h[0] = 0x67452301u;
    ctx->u.h128.h[1] = 0xefcdab89u;
    ctx->u.h128.h[2] = 0x98badcfeu;
    ctx->u.h128.h[3] = 0x10325476u;
    ctx->u.h128.total = 0;
    ctx->u.h128.pos = 0;
}

void md5_update(DigestCtx *ctx, const uint8_t *data, size_t len)
{
    size_t pos = ctx->u.h128.pos;

    if (len == 0)
        return;

    ctx->u.h128.total += (uint64_t)len;

    if (pos > 0) {
        size_t need = 64 - pos;
        if (len < need) {
            memcpy(ctx->u.h128.buf + pos, data, len);
            ctx->u.h128.pos = pos + len;
            return;
        }
        memcpy(ctx->u.h128.buf + pos, data, need);
        md5_compress(ctx->u.h128.h, ctx->u.h128.buf);
        data += need;
        len -= need;
    }

    while (len >= 64) {
        md5_compress(ctx->u.h128.h, data);
        data += 64;
        len -= 64;
    }

    if (len > 0)
        memcpy(ctx->u.h128.buf, data, len);
    ctx->u.h128.pos = len;
}

void md5_final(DigestCtx *ctx, uint8_t *out)
{
    uint8_t *buf = ctx->u.h128.buf;
    size_t pos = ctx->u.h128.pos;
    uint64_t bits = ctx->u.h128.total * 8u;
    int i;

    buf[pos++] = 0x80;
    if (pos > 56) {
        memset(buf + pos, 0, 64 - pos);
        md5_compress(ctx->u.h128.h, buf);
        pos = 0;
    }
    memset(buf + pos, 0, 56 - pos);
    cl_store_le32(buf + 56, (uint32_t)bits);
    cl_store_le32(buf + 60, (uint32_t)(bits >> 32));
    md5_compress(ctx->u.h128.h, buf);

    for (i = 0; i < 4; i++)
        cl_store_le32(out + i * 4, ctx->u.h128.h[i]);

    cl_secure_zero(ctx, sizeof(*ctx));
}
