#include "mac/hmac.h"
#include "common/common.h"
#include "common/mem.h"
#include "cryptolib.h"

#include <string.h>

int crypto_pbkdf2(DigestAlgorithm algorithm,
                  const void *password, size_t password_len,
                  const void *salt, size_t salt_len,
                  uint32_t iterations,
                  void *out, size_t out_len)
{
    const DigestSpec *spec = digest_spec_for(algorithm);
    size_t hlen;
    size_t blocks;
    size_t done = 0;
    uint32_t block;
    uint8_t u[64];
    uint8_t t[64];
    uint8_t be[4];
    HmacCtx base;
    DigestCtx outer;

    if (spec == NULL)
        return CryptoErrParam;
    if (password == NULL && password_len != 0)
        return CryptoErrParam;
    if (salt == NULL && salt_len != 0)
        return CryptoErrParam;
    if (out == NULL || out_len == 0 || iterations == 0)
        return CryptoErrParam;

    hlen = spec->digest_size;
    blocks = out_len / hlen + (out_len % hlen != 0 ? 1u : 0u);
    if (blocks > 0xffffffffu)
        return CryptoErrSize;

    /* 口令只扩展一次：内外层各压完一个 pad 分组的状态，之后每轮直接复制 */
    cl_hmac_init(&base, spec, password, password_len);
    outer.spec = spec;
    spec->init(&outer);
    spec->update(&outer, base.opad, base.block_size);

    for (block = 1; (size_t)block <= blocks; block++) {
        DigestCtx ctx;
        size_t j;
        size_t take;

        cl_store_be32(be, block);

        ctx = base.inner;
        spec->update(&ctx, (const uint8_t *)salt, salt_len);
        spec->update(&ctx, be, sizeof(be));
        spec->final(&ctx, u);
        ctx = outer;
        spec->update(&ctx, u, hlen);
        spec->final(&ctx, u);
        memcpy(t, u, hlen);

        for (j = 1; j < (size_t)iterations; j++) {
            size_t k;
            ctx = base.inner;
            spec->update(&ctx, u, hlen);
            spec->final(&ctx, u);
            ctx = outer;
            spec->update(&ctx, u, hlen);
            spec->final(&ctx, u);
            for (k = 0; k < hlen; k++)
                t[k] ^= u[k];
        }

        take = CL_MIN(hlen, out_len - done);
        memcpy((uint8_t *)out + done, t, take);
        done += take;
    }

    cl_secure_zero(&base, sizeof(base));
    cl_secure_zero(&outer, sizeof(outer));
    cl_secure_zero(u, sizeof(u));
    cl_secure_zero(t, sizeof(t));
    return CryptoOK;
}

int crypto_hkdf(DigestAlgorithm algorithm,
                const void *ikm, size_t ikm_len,
                const void *salt, size_t salt_len,
                const void *info, size_t info_len,
                void *out, size_t out_len)
{
    const DigestSpec *spec = digest_spec_for(algorithm);
    size_t hlen;
    uint8_t prk[64];
    uint8_t t[64];
    uint8_t zero_salt[64];
    uint8_t counter = 1;
    size_t tlen = 0;
    size_t done = 0;
    HmacCtx ctx;

    if (spec == NULL)
        return CryptoErrParam;
    if (ikm == NULL && ikm_len != 0)
        return CryptoErrParam;
    if (salt == NULL && salt_len != 0)
        return CryptoErrParam;
    if (info == NULL && info_len != 0)
        return CryptoErrParam;
    if (out == NULL || out_len == 0)
        return CryptoErrParam;

    hlen = spec->digest_size;
    if (out_len > 255u * hlen)
        return CryptoErrSize;

    memset(zero_salt, 0, sizeof(zero_salt));
    if (salt_len == 0) {
        cl_hmac_init(&ctx, spec, zero_salt, hlen);
    } else {
        cl_hmac_init(&ctx, spec, salt, salt_len);
    }
    cl_hmac_update(&ctx, ikm, ikm_len);
    cl_hmac_final(&ctx, prk);

    while (done < out_len) {
        size_t take;

        cl_hmac_init(&ctx, spec, prk, hlen);
        if (tlen > 0)
            cl_hmac_update(&ctx, t, tlen);
        cl_hmac_update(&ctx, info, info_len);
        cl_hmac_update(&ctx, &counter, 1);
        cl_hmac_final(&ctx, t);
        tlen = hlen;

        take = CL_MIN(hlen, out_len - done);
        memcpy((uint8_t *)out + done, t, take);
        done += take;
        counter++;
    }

    cl_secure_zero(prk, sizeof(prk));
    cl_secure_zero(t, sizeof(t));
    cl_secure_zero(zero_salt, sizeof(zero_salt));
    return CryptoOK;
}
