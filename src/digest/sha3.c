#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* rho 偏移, 下标为 x + 5*y */
static const uint8_t KECCAK_RHO[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14
};

static void keccak_f1600(uint64_t s[25])
{
    uint64_t c[5], b[25];
    int round, x, y;

    for (round = 0; round < 24; round++) {
        for (x = 0; x < 5; x++)
            c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];

        for (x = 0; x < 5; x++) {
            uint64_t d = c[(x + 4) % 5] ^ cl_rotl64(c[(x + 1) % 5], 1);
            for (y = 0; y < 25; y += 5)
                s[y + x] ^= d;
        }

        for (x = 0; x < 5; x++) {
            for (y = 0; y < 5; y++) {
                int dst = y + 5 * ((2 * x + 3 * y) % 5);
                b[dst] = cl_rotl64(s[x + 5 * y], KECCAK_RHO[x + 5 * y]);
            }
        }

        for (y = 0; y < 5; y++) {
            for (x = 0; x < 5; x++) {
                s[x + 5 * y] = b[x + 5 * y] ^
                    ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }

        s[0] ^= KECCAK_RC[round];
    }
}

CL_INLINE void keccak_xor_byte(uint64_t s[25], size_t pos, uint8_t v)
{
    s[pos / 8] ^= (uint64_t)v << (8 * (pos % 8));
}

CL_INLINE uint8_t keccak_get_byte(const uint64_t s[25], size_t pos)
{
    return (uint8_t)(s[pos / 8] >> (8 * (pos % 8)));
}

static void sha3_init(DigestCtx *ctx)
{
    memset(ctx->u.keccak.s, 0, sizeof(ctx->u.keccak.s));
    ctx->u.keccak.total = 0;
    ctx->u.keccak.pos = 0;
}

void sha3_224_init(DigestCtx *ctx) { sha3_init(ctx); }
void sha3_256_init(DigestCtx *ctx) { sha3_init(ctx); }
void sha3_384_init(DigestCtx *ctx) { sha3_init(ctx); }
void sha3_512_init(DigestCtx *ctx) { sha3_init(ctx); }

void sha3_update(DigestCtx *ctx, const uint8_t *data, size_t len)
{
    size_t rate = ctx->spec->block_size;
    size_t pos = ctx->u.keccak.pos;
    size_t i;

    if (len == 0)
        return;

    ctx->u.keccak.total += (uint64_t)len;

    for (i = 0; i < len; i++) {
        if (pos == rate) {
            keccak_f1600(ctx->u.keccak.s);
            pos = 0;
        }
        keccak_xor_byte(ctx->u.keccak.s, pos, data[i]);
        pos++;
    }
    ctx->u.keccak.pos = pos;
}

void sha3_final(DigestCtx *ctx, uint8_t *out)
{
    size_t rate = ctx->spec->block_size;
    size_t out_len = ctx->spec->digest_size;
    size_t pos = ctx->u.keccak.pos;
    size_t i;

    keccak_xor_byte(ctx->u.keccak.s, pos, 0x06);
    keccak_xor_byte(ctx->u.keccak.s, rate - 1, 0x80);
    keccak_f1600(ctx->u.keccak.s);

    for (i = 0; i < out_len; i++)
        out[i] = keccak_get_byte(ctx->u.keccak.s, i);

    cl_secure_zero(ctx, sizeof(*ctx));
}
