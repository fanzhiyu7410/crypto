#include "mac/hmac.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

void cl_hmac_init(HmacCtx *ctx, const DigestSpec *spec,
                  const void *key, size_t key_len)
{
    uint8_t kpad[DIGEST_MAX_BLOCK];
    size_t i;

    ctx->spec = spec;
    ctx->block_size = spec->block_size;
    ctx->mac_size = spec->digest_size;

    memset(kpad, 0, sizeof(kpad));
    if (key_len > ctx->block_size)
        digest_compute(spec, (const uint8_t *)key, key_len, NULL, 0, kpad);
    else if (key_len > 0)
        memcpy(kpad, key, key_len);

    for (i = 0; i < ctx->block_size; i++) {
        kpad[i] ^= 0x36;
    }

    ctx->inner.spec = spec;
    spec->init(&ctx->inner);
    spec->update(&ctx->inner, kpad, ctx->block_size);

    for (i = 0; i < ctx->block_size; i++)
        ctx->opad[i] = kpad[i] ^ 0x36 ^ 0x5c;

    cl_secure_zero(kpad, sizeof(kpad));
}

void cl_hmac_update(HmacCtx *ctx, const void *data, size_t len)
{
    ctx->spec->update(&ctx->inner, (const uint8_t *)data, len);
}

void cl_hmac_final(HmacCtx *ctx, uint8_t *out)
{
    uint8_t inner[64];
    uint8_t outer[64];

    ctx->spec->final(&ctx->inner, inner);

    ctx->inner.spec = ctx->spec;
    ctx->spec->init(&ctx->inner);
    ctx->spec->update(&ctx->inner, ctx->opad, ctx->block_size);
    ctx->spec->update(&ctx->inner, inner, ctx->mac_size);
    ctx->spec->final(&ctx->inner, outer);

    memcpy(out, outer, ctx->mac_size);
    cl_secure_zero(inner, sizeof(inner));
    cl_secure_zero(outer, sizeof(outer));
    cl_secure_zero(ctx, sizeof(*ctx));
}

int crypto_hmac(DigestAlgorithm algorithm,
                const void *key, size_t key_len,
                const void *data, size_t data_len,
                void *out, size_t out_cap, size_t *out_len)
{
    const DigestSpec *spec = digest_spec_for(algorithm);
    HmacCtx ctx;
    uint8_t mac[64];
    size_t n;

    if (spec == NULL)
        return CryptoErrParam;
    if (key == NULL && key_len != 0)
        return CryptoErrParam;
    if (data == NULL && data_len != 0)
        return CryptoErrParam;
    if (out == NULL || out_cap == 0)
        return CryptoErrParam;

    cl_hmac_init(&ctx, spec, key, key_len);
    cl_hmac_update(&ctx, data, data_len);
    cl_hmac_final(&ctx, mac);

    n = CL_MIN(out_cap, spec->digest_size);
    memcpy(out, mac, n);
    if (out_len != NULL)
        *out_len = n;

    cl_secure_zero(mac, sizeof(mac));
    return CryptoOK;
}
