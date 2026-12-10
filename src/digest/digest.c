#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <stdlib.h>
#include <string.h>

struct CryptoDigest {
    DigestCtx ctx;
    const DigestSpec *spec;
    int finalized;
};

static const DigestSpec SPEC_MD5 = {
    64, 16, md5_init, md5_update, md5_final
};
static const DigestSpec SPEC_SHA1 = {
    64, 20, sha1_init, sha1_update, sha1_final
};
static const DigestSpec SPEC_SHA224 = {
    64, 28, sha224_init, sha256_update, sha256_final
};
static const DigestSpec SPEC_SHA256 = {
    64, 32, sha256_init, sha256_update, sha256_final
};
static const DigestSpec SPEC_SHA384 = {
    128, 48, sha384_init, sha512_update, sha512_final
};
static const DigestSpec SPEC_SHA512 = {
    128, 64, sha512_init, sha512_update, sha512_final
};
static const DigestSpec SPEC_SHA512_224 = {
    128, 28, sha512_224_init, sha512_update, sha512_final
};
static const DigestSpec SPEC_SHA512_256 = {
    128, 32, sha512_256_init, sha512_update, sha512_final
};
static const DigestSpec SPEC_SHA3_224 = {
    144, 28, sha3_224_init, sha3_update, sha3_final
};
static const DigestSpec SPEC_SHA3_256 = {
    136, 32, sha3_256_init, sha3_update, sha3_final
};
static const DigestSpec SPEC_SHA3_384 = {
    104, 48, sha3_384_init, sha3_update, sha3_final
};
static const DigestSpec SPEC_SHA3_512 = {
    72, 64, sha3_512_init, sha3_update, sha3_final
};
static const DigestSpec SPEC_SM3 = {
    64, 32, sm3_init, sm3_update, sm3_final
};

const DigestSpec *digest_spec_for(DigestAlgorithm algorithm)
{
    switch (algorithm) {
    case DigestMD5:       return &SPEC_MD5;
    case DigestSHA1:      return &SPEC_SHA1;
    case DigestSHA224:    return &SPEC_SHA224;
    case DigestSHA256:    return &SPEC_SHA256;
    case DigestSHA384:    return &SPEC_SHA384;
    case DigestSHA512:    return &SPEC_SHA512;
    case DigestSHA512_224:return &SPEC_SHA512_224;
    case DigestSHA512_256:return &SPEC_SHA512_256;
    case DigestSHA3_224:  return &SPEC_SHA3_224;
    case DigestSHA3_256:  return &SPEC_SHA3_256;
    case DigestSHA3_384:  return &SPEC_SHA3_384;
    case DigestSHA3_512:  return &SPEC_SHA3_512;
    case DigestSM3:       return &SPEC_SM3;
    default:              return NULL;
    }
}

void digest_compute(const DigestSpec *spec,
                    const uint8_t *a, size_t a_len,
                    const uint8_t *b, size_t b_len,
                    uint8_t *out)
{
    DigestCtx ctx;
    uint8_t tmp[64];

    ctx.spec = spec;
    spec->init(&ctx);
    if (a_len > 0)
        spec->update(&ctx, a, a_len);
    if (b_len > 0)
        spec->update(&ctx, b, b_len);
    spec->final(&ctx, tmp);
    memcpy(out, tmp, spec->digest_size);
    cl_secure_zero(tmp, sizeof(tmp));
}

size_t crypto_digest_size(DigestAlgorithm algorithm)
{
    const DigestSpec *spec = digest_spec_for(algorithm);
    return spec ? spec->digest_size : 0;
}

size_t crypto_digest_block_size(DigestAlgorithm algorithm)
{
    const DigestSpec *spec = digest_spec_for(algorithm);
    return spec ? spec->block_size : 0;
}

int crypto_digest_init(CryptoDigest **ctx_out, DigestAlgorithm algorithm)
{
    CryptoDigest *ctx;
    const DigestSpec *spec;

    if (ctx_out == NULL)
        return CryptoErrParam;
    *ctx_out = NULL;
    spec = digest_spec_for(algorithm);
    if (spec == NULL)
        return CryptoErrParam;

    ctx = (CryptoDigest *)calloc(1, sizeof(*ctx));
    if (ctx == NULL)
        return CryptoErrInternal;
    ctx->spec = spec;
    ctx->ctx.spec = spec;
    spec->init(&ctx->ctx);
    *ctx_out = ctx;
    return CryptoOK;
}

int crypto_digest_update(CryptoDigest *ctx, const void *data, size_t len)
{
    if (ctx == NULL || ctx->finalized)
        return CryptoErrParam;
    if (data == NULL && len != 0)
        return CryptoErrParam;
    if (len > 0)
        ctx->spec->update(&ctx->ctx, (const uint8_t *)data, len);
    return CryptoOK;
}

int crypto_digest_final(CryptoDigest *ctx, void *out, size_t out_cap,
                        size_t *out_len)
{
    uint8_t tmp[64];
    size_t n;

    if (ctx == NULL || ctx->finalized)
        return CryptoErrParam;
    if (out == NULL || out_cap == 0)
        return CryptoErrParam;

    ctx->spec->final(&ctx->ctx, tmp);
    ctx->finalized = 1;
    n = CL_MIN(out_cap, ctx->spec->digest_size);
    memcpy(out, tmp, n);
    if (out_len != NULL)
        *out_len = n;
    cl_secure_zero(tmp, sizeof(tmp));
    return CryptoOK;
}

void crypto_digest_free(CryptoDigest *ctx)
{
    if (ctx == NULL)
        return;
    cl_secure_zero(ctx, sizeof(*ctx));
    free(ctx);
}

int crypto_digest(DigestAlgorithm algorithm,
                  const void *data, size_t data_len,
                  void *out, size_t out_cap, size_t *out_len)
{
    CryptoDigest *ctx = NULL;
    int rc;

    rc = crypto_digest_init(&ctx, algorithm);
    if (rc != CryptoOK)
        return rc;
    rc = crypto_digest_update(ctx, data, data_len);
    if (rc != CryptoOK) {
        crypto_digest_free(ctx);
        return rc;
    }
    rc = crypto_digest_final(ctx, out, out_cap, out_len);
    crypto_digest_free(ctx);
    return rc;
}
