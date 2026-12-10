#ifndef CRYPTOLIB_HMAC_H
#define CRYPTOLIB_HMAC_H

#include "digest/digest_internal.h"

typedef struct {
    const DigestSpec *spec;
    DigestCtx inner;
    uint8_t opad[DIGEST_MAX_BLOCK];
    size_t block_size;
    size_t mac_size;
} HmacCtx;

void cl_hmac_init(HmacCtx *ctx, const DigestSpec *spec,
                  const void *key, size_t key_len);
void cl_hmac_update(HmacCtx *ctx, const void *data, size_t len);
void cl_hmac_final(HmacCtx *ctx, uint8_t *out);

#endif /* CRYPTOLIB_HMAC_H */
