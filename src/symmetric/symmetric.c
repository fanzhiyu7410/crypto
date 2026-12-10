#include "symmetric/cipher_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

typedef union {
    AesCtx aes;
    Sm4Ctx sm4;
} CipherCtx;

typedef struct {
    const BlockCipherVTable *vt;
    size_t default_key_size;
    int is_aes;
} CipherAlgo;

static int cipher_algo_for(SymmetricAlgorithm algorithm, CipherAlgo *algo)
{
    switch (algorithm) {
    case SymmetricAES128:
        algo->vt = &aes_vtable;
        algo->default_key_size = 16;
        algo->is_aes = 1;
        return CryptoOK;
    case SymmetricAES192:
        algo->vt = &aes_vtable;
        algo->default_key_size = 24;
        algo->is_aes = 1;
        return CryptoOK;
    case SymmetricAES256:
        algo->vt = &aes_vtable;
        algo->default_key_size = 32;
        algo->is_aes = 1;
        return CryptoOK;
    case SymmetricSM4:
        algo->vt = &sm4_vtable;
        algo->default_key_size = 16;
        algo->is_aes = 0;
        return CryptoOK;
    default:
        return CryptoErrParam;
    }
}

size_t crypto_cipher_block_size(SymmetricAlgorithm algorithm)
{
    CipherAlgo algo;
    if (cipher_algo_for(algorithm, &algo) != CryptoOK)
        return 0;
    return algo.vt->block_size;
}

size_t crypto_cipher_key_size(SymmetricAlgorithm algorithm)
{
    CipherAlgo algo;
    if (cipher_algo_for(algorithm, &algo) != CryptoOK)
        return 0;
    return algo.default_key_size;
}

void crypto_cipher_params_init(CipherParams *params)
{
    if (params == NULL)
        return;
    memset(params, 0, sizeof(*params));
    params->mode = CipherModeECB;
    params->padding = PaddingPKCS7;
    params->key_bits = 0;
}

static int resolve_key_size(const CipherAlgo *algo, const CipherParams *params,
                            size_t key_len, size_t *key_size)
{
    uint32_t bits = (params != NULL && params->key_bits != 0)
                        ? params->key_bits
                        : (uint32_t)(algo->default_key_size * 8);

    if (algo->is_aes) {
        if (bits != 128 && bits != 192 && bits != 256)
            return CryptoErrKey;
    } else {
        if (bits != 128)
            return CryptoErrKey;
    }

    *key_size = bits / 8;
    if (key_len != *key_size)
        return CryptoErrKey;
    return CryptoOK;
}

static int setup_cipher(const CipherAlgo *algo, const CipherParams *params,
                        const void *key, size_t key_len, CipherCtx *ctx,
                        const void **ctx_ptr)
{
    size_t key_size = 0;
    int rc = resolve_key_size(algo, params, key_len, &key_size);
    if (rc != CryptoOK)
        return rc;
    if (key == NULL)
        return CryptoErrParam;

    if (algo->is_aes) {
        aes_set_key(&ctx->aes, (const uint8_t *)key, key_size);
        *ctx_ptr = &ctx->aes;
    } else {
        sm4_set_key(&ctx->sm4, (const uint8_t *)key);
        *ctx_ptr = &ctx->sm4;
    }
    return CryptoOK;
}

static CipherMode effective_mode(const CipherParams *params)
{
    if (params == NULL || params->mode == 0)
        return CipherModeECB;
    return params->mode;
}

static int check_iv(const CipherParams *params, size_t block_size,
                    CipherMode mode)
{
    if (mode == CipherModeGCM)
        return (params != NULL && params->iv != NULL && params->iv_len > 0)
                   ? CryptoOK
                   : CryptoErrParam;

    if (mode == CipherModeCBC || mode == CipherModeCTR) {
        return (params != NULL && params->iv != NULL &&
                params->iv_len == block_size)
                   ? CryptoOK
                   : CryptoErrParam;
    }

    return CryptoOK;
}

int crypto_cipher_encrypt(SymmetricAlgorithm algorithm,
                          const CipherParams *params,
                          const void *key, size_t key_len,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len,
                          uint8_t *tag, size_t tag_cap, size_t *tag_len)
{
    CipherAlgo algo;
    CipherCtx ctx;
    const void *ctx_ptr = NULL;
    CipherMode mode;
    PaddingMode padding;
    size_t bs;
    size_t required;
    size_t written;
    int rc;

    if (out_len != NULL)
        *out_len = 0;
    if (tag_len != NULL)
        *tag_len = 0;

    if (cipher_algo_for(algorithm, &algo) != CryptoOK)
        return CryptoErrParam;
    if (out == NULL)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;

    bs = algo.vt->block_size;
    mode = effective_mode(params);
    padding = (params != NULL) ? params->padding : PaddingPKCS7;

    if (padding != PaddingNone && padding != PaddingPKCS7)
        return CryptoErrParam;
    if (mode != CipherModeECB && mode != CipherModeCBC &&
        mode != CipherModeCTR && mode != CipherModeGCM)
        return CryptoErrParam;
    if (check_iv(params, bs, mode) != CryptoOK)
        return CryptoErrParam;

    rc = setup_cipher(&algo, params, key, key_len, &ctx, &ctx_ptr);
    if (rc != CryptoOK)
        return rc;

    switch (mode) {
    case CipherModeECB:
    case CipherModeCBC:
        if (padding == PaddingPKCS7) {
            required = in_len + (bs - in_len % bs);
        } else {
            if (in_len % bs != 0) {
                rc = CryptoErrSize;
                goto done;
            }
            required = in_len;
        }
        if (out_cap < required) {
            rc = CryptoErrSize;
            goto done;
        }
        if (in_len > 0)
            memmove(out, in, in_len);
        if (padding == PaddingPKCS7) {
            rc = cl_pkcs7_pad((uint8_t *)out, in_len, bs, out_cap, &written);
            if (rc != CryptoOK)
                goto done;
        } else {
            written = in_len;
        }
        if (mode == CipherModeECB)
            cipher_ecb_encrypt(algo.vt, ctx_ptr, (uint8_t *)out, written);
        else
            cipher_cbc_encrypt(algo.vt, ctx_ptr, params->iv,
                               (uint8_t *)out, written);
        break;

    case CipherModeCTR:
        if (out_cap < in_len) {
            rc = CryptoErrSize;
            goto done;
        }
        if (in_len > 0)
            memmove(out, in, in_len);
        cipher_ctr_crypt(algo.vt, ctx_ptr, params->iv, (uint8_t *)out, in_len);
        written = in_len;
        break;

    case CipherModeGCM:
        if (out_cap < in_len) {
            rc = CryptoErrSize;
            goto done;
        }
        if (tag == NULL || tag_cap == 0) {
            rc = CryptoErrParam;
            goto done;
        }
        {
            size_t tlen = CL_MIN(tag_cap, (size_t)16);
            if (tlen < 4) {
                rc = CryptoErrParam;
                goto done;
            }
            rc = cl_gcm_encrypt(algo.vt, ctx_ptr,
                                params->iv, params->iv_len,
                                params->aad, params->aad_len,
                                (const uint8_t *)in, in_len,
                                (uint8_t *)out, tag, tlen);
            if (rc != CryptoOK)
                goto done;
            if (tag_len != NULL)
                *tag_len = tlen;
        }
        written = in_len;
        break;

    default:
        rc = CryptoErrParam;
        goto done;
    }

    if (out_len != NULL)
        *out_len = written;
    rc = CryptoOK;

done:
    cl_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

int crypto_cipher_decrypt(SymmetricAlgorithm algorithm,
                          const CipherParams *params,
                          const void *key, size_t key_len,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len,
                          const uint8_t *tag, size_t tag_len)
{
    CipherAlgo algo;
    CipherCtx ctx;
    const void *ctx_ptr = NULL;
    CipherMode mode;
    PaddingMode padding;
    size_t bs;
    size_t written;
    int rc;

    if (out_len != NULL)
        *out_len = 0;

    if (cipher_algo_for(algorithm, &algo) != CryptoOK)
        return CryptoErrParam;
    if (out == NULL)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;

    bs = algo.vt->block_size;
    mode = effective_mode(params);
    padding = (params != NULL) ? params->padding : PaddingPKCS7;

    if (padding != PaddingNone && padding != PaddingPKCS7)
        return CryptoErrParam;
    if (mode != CipherModeECB && mode != CipherModeCBC &&
        mode != CipherModeCTR && mode != CipherModeGCM)
        return CryptoErrParam;
    if (check_iv(params, bs, mode) != CryptoOK)
        return CryptoErrParam;

    rc = setup_cipher(&algo, params, key, key_len, &ctx, &ctx_ptr);
    if (rc != CryptoOK)
        return rc;

    switch (mode) {
    case CipherModeECB:
    case CipherModeCBC:
        if (in_len == 0 || in_len % bs != 0) {
            rc = CryptoErrSize;
            goto done;
        }
        if (out_cap < in_len) {
            rc = CryptoErrSize;
            goto done;
        }
        if (out != in)
            memcpy(out, in, in_len);
        if (mode == CipherModeECB)
            cipher_ecb_decrypt(algo.vt, ctx_ptr, (uint8_t *)out, in_len);
        else
            cipher_cbc_decrypt(algo.vt, ctx_ptr, params->iv,
                               (uint8_t *)out, in_len);
        if (padding == PaddingPKCS7) {
            rc = cl_pkcs7_unpad((uint8_t *)out, in_len, bs, &written);
            if (rc != CryptoOK) {
                if (in_len > 0)
                    cl_secure_zero(out, in_len);
                goto done;
            }
        } else {
            written = in_len;
        }
        break;

    case CipherModeCTR:
        if (out_cap < in_len) {
            rc = CryptoErrSize;
            goto done;
        }
        if (in_len > 0)
            memmove(out, in, in_len);
        cipher_ctr_crypt(algo.vt, ctx_ptr, params->iv, (uint8_t *)out, in_len);
        written = in_len;
        break;

    case CipherModeGCM:
        if (out_cap < in_len) {
            rc = CryptoErrSize;
            goto done;
        }
        rc = cl_gcm_decrypt(algo.vt, ctx_ptr,
                            params->iv, params->iv_len,
                            params->aad, params->aad_len,
                            (const uint8_t *)in, in_len,
                            (uint8_t *)out, tag, tag_len);
        if (rc != CryptoOK)
            goto done;
        written = in_len;
        break;

    default:
        rc = CryptoErrParam;
        goto done;
    }

    if (out_len != NULL)
        *out_len = written;
    rc = CryptoOK;

done:
    cl_secure_zero(&ctx, sizeof(ctx));
    return rc;
}
