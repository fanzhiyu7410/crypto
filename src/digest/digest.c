#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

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

int crypto_digest(DigestAlgorithm algorithm,
                  const void *data, size_t data_len,
                  void *out, size_t out_cap, size_t *out_len)
{
    const DigestSpec *spec = digest_spec_for(algorithm);
    DigestCtx ctx;
    uint8_t tmp[64];
    size_t n;

    if (spec == NULL)
        return CryptoErrParam;
    if (data == NULL && data_len != 0)
        return CryptoErrParam;
    if (out == NULL || out_cap == 0)
        return CryptoErrParam;

    ctx.spec = spec;
    spec->init(&ctx);
    spec->update(&ctx, (const uint8_t *)data, data_len);
    spec->final(&ctx, tmp);

    n = CL_MIN(out_cap, spec->digest_size);
    memcpy(out, tmp, n);
    if (out_len != NULL)
        *out_len = n;

    cl_secure_zero(tmp, sizeof(tmp));
    return CryptoOK;
}
