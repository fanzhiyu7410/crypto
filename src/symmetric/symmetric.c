#include "symmetric/cipher_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <stdlib.h>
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

struct CryptoCipher {
    CipherCtx cipher;
    const void *ctx_ptr;
    const BlockCipherVTable *vt;
    CipherMode mode;
    PaddingMode padding;
    int encrypt;
    int finalized;
    int started;
    size_t block_size;

    uint8_t iv[16];
    uint8_t buf[32]; /* 最多缓存 2 个块（CBC 解密保留末块） */
    size_t buf_len;

    uint8_t counter[16];
    uint8_t stream[256];
    size_t stream_len;
    size_t stream_off;

    GcmStream gcm;
};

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
}

static int setup_cipher(const CipherAlgo *algo, const void *key, size_t key_len,
                        CipherCtx *ctx, const void **ctx_ptr)
{
    if (key == NULL)
        return CryptoErrParam;
    if (key_len != algo->default_key_size)
        return CryptoErrKey;

    if (algo->is_aes) {
        aes_set_key(&ctx->aes, (const uint8_t *)key, algo->default_key_size);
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

static void ctr_inc(uint8_t *counter, size_t bs)
{
    size_t i;

    for (i = bs; i > 0; i--) {
        if (++counter[i - 1] != 0)
            break;
    }
}

static int block_process_one(CryptoCipher *ctx, const uint8_t *in, uint8_t *out)
{
    size_t i;
    size_t bs = ctx->block_size;

    if (ctx->mode == CipherModeECB) {
        if (ctx->encrypt)
            ctx->vt->encrypt_block(ctx->ctx_ptr, in, out);
        else
            ctx->vt->decrypt_block(ctx->ctx_ptr, in, out);
        return CryptoOK;
    }

    if (ctx->mode == CipherModeCBC) {
        if (ctx->encrypt) {
            for (i = 0; i < bs; i++)
                out[i] = (uint8_t)(in[i] ^ ctx->iv[i]);
            ctx->vt->encrypt_block(ctx->ctx_ptr, out, out);
            memcpy(ctx->iv, out, bs);
        } else {
            uint8_t next_iv[16];

            memcpy(next_iv, in, bs);
            ctx->vt->decrypt_block(ctx->ctx_ptr, in, out);
            for (i = 0; i < bs; i++)
                out[i] = (uint8_t)(out[i] ^ ctx->iv[i]);
            memcpy(ctx->iv, next_iv, bs);
            cl_secure_zero(next_iv, sizeof(next_iv));
        }
        return CryptoOK;
    }
    return CryptoErrParam;
}

static int block_process_many(CryptoCipher *ctx, const uint8_t *in, uint8_t *out,
                              size_t nblocks)
{
    size_t bs = ctx->block_size;
    size_t i;

    if (nblocks == 0)
        return CryptoOK;

    if (ctx->mode == CipherModeECB) {
        if (ctx->encrypt && ctx->vt->encrypt_blocks != NULL)
            ctx->vt->encrypt_blocks(ctx->ctx_ptr, in, out, nblocks);
        else if (!ctx->encrypt && ctx->vt->decrypt_blocks != NULL)
            ctx->vt->decrypt_blocks(ctx->ctx_ptr, in, out, nblocks);
        else {
            for (i = 0; i < nblocks; i++) {
                int rc = block_process_one(ctx, in + i * bs, out + i * bs);
                if (rc != CryptoOK)
                    return rc;
            }
        }
        return CryptoOK;
    }

    if (ctx->mode == CipherModeCBC) {
        if (ctx->vt == &aes_vtable) {
            const AesCtx *aes = (const AesCtx *)ctx->ctx_ptr;
            if (ctx->encrypt)
                aes_cbc_encrypt_blocks(aes, ctx->iv, in, out, nblocks);
            else
                aes_cbc_decrypt_blocks(aes, ctx->iv, in, out, nblocks);
            return CryptoOK;
        }
        if (ctx->vt == &sm4_vtable) {
            const Sm4Ctx *sm4 = (const Sm4Ctx *)ctx->ctx_ptr;
            if (ctx->encrypt)
                sm4_cbc_encrypt_blocks(sm4, ctx->iv, in, out, nblocks);
            else
                sm4_cbc_decrypt_blocks(sm4, ctx->iv, in, out, nblocks);
            return CryptoOK;
        }

        if (ctx->encrypt) {
            for (i = 0; i < nblocks; i++) {
                int rc = block_process_one(ctx, in + i * bs, out + i * bs);
                if (rc != CryptoOK)
                    return rc;
            }
            return CryptoOK;
        }

        /* 通用 CBC 解密：有 decrypt_blocks 时按 8 块批处理 */
        if (ctx->vt->decrypt_blocks != NULL && bs == 16) {
            size_t off = 0;
            for (; off + 8u <= nblocks; off += 8u) {
                uint8_t cts[128];
                size_t b;
                size_t j;

                memcpy(cts, in + off * 16u, 128);
                ctx->vt->decrypt_blocks(ctx->ctx_ptr, in + off * 16u,
                                       out + off * 16u, 8);
                for (j = 0; j < 16; j++)
                    out[off * 16u + j] ^= ctx->iv[j];
                for (b = 1; b < 8; b++) {
                    for (j = 0; j < 16; j++)
                        out[off * 16u + b * 16u + j] ^=
                            cts[(b - 1) * 16u + j];
                }
                memcpy(ctx->iv, cts + 112, 16);
                cl_secure_zero(cts, sizeof(cts));
            }
            for (; off < nblocks; off++) {
                int rc = block_process_one(ctx, in + off * bs, out + off * bs);
                if (rc != CryptoOK)
                    return rc;
            }
            return CryptoOK;
        }

        for (i = 0; i < nblocks; i++) {
            int rc = block_process_one(ctx, in + i * bs, out + i * bs);
            if (rc != CryptoOK)
                return rc;
        }
        return CryptoOK;
    }
    return CryptoErrParam;
}

int crypto_cipher_init(CryptoCipher **ctx_out,
                       SymmetricAlgorithm algorithm,
                       const CipherParams *params,
                       const void *key, size_t key_len,
                       int encrypt)
{
    CryptoCipher *ctx;
    CipherAlgo algo;
    CipherMode mode;
    PaddingMode padding;
    size_t bs;
    int rc;

    if (ctx_out == NULL)
        return CryptoErrParam;
    *ctx_out = NULL;

    if (cipher_algo_for(algorithm, &algo) != CryptoOK)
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
    if (mode == CipherModeCTR || mode == CipherModeGCM) {
        if (padding != PaddingNone && padding != PaddingPKCS7)
            return CryptoErrParam;
        /* CTR/GCM 忽略填充；允许默认 PKCS7 枚举值 */
    }

    ctx = (CryptoCipher *)calloc(1, sizeof(*ctx));
    if (ctx == NULL)
        return CryptoErrInternal;

    rc = setup_cipher(&algo, key, key_len, &ctx->cipher, &ctx->ctx_ptr);
    if (rc != CryptoOK) {
        free(ctx);
        return rc;
    }

    ctx->vt = algo.vt;
    ctx->mode = mode;
    ctx->padding = padding;
    ctx->encrypt = encrypt ? 1 : 0;
    ctx->block_size = bs;

    if (mode == CipherModeCBC || mode == CipherModeCTR) {
        memcpy(ctx->iv, params->iv, bs);
        if (mode == CipherModeCTR)
            memcpy(ctx->counter, params->iv, bs);
    }

    if (mode == CipherModeGCM) {
        rc = cl_gcm_stream_init(&ctx->gcm, ctx->vt, ctx->ctx_ptr,
                                params->iv, params->iv_len, ctx->encrypt);
        if (rc != CryptoOK) {
            cl_secure_zero(ctx, sizeof(*ctx));
            free(ctx);
            return rc;
        }
        if (params->aad != NULL && params->aad_len > 0) {
            rc = cl_gcm_stream_aad(&ctx->gcm, params->aad, params->aad_len);
            if (rc != CryptoOK) {
                cl_secure_zero(ctx, sizeof(*ctx));
                free(ctx);
                return rc;
            }
        }
    }

    *ctx_out = ctx;
    return CryptoOK;
}

int crypto_cipher_update_aad(CryptoCipher *ctx, const void *aad, size_t aad_len)
{
    if (ctx == NULL || ctx->finalized)
        return CryptoErrParam;
    if (ctx->mode != CipherModeGCM)
        return CryptoErrAlgo;
    if (ctx->started)
        return CryptoErrParam;
    if (aad == NULL && aad_len != 0)
        return CryptoErrParam;
    return cl_gcm_stream_aad(&ctx->gcm, (const uint8_t *)aad, aad_len);
}

static int stream_ctr_update(CryptoCipher *ctx, const uint8_t *in, size_t in_len,
                             uint8_t *out)
{
    size_t off = 0;
    size_t bs = ctx->block_size;
    size_t i;

    while (off < in_len) {
        if (ctx->stream_off >= ctx->stream_len)
            ctx->stream_off = 0;

        if (ctx->stream_off == 0) {
            size_t avail = in_len - off;

            /* AES-NI / ARMv8-AES：寄存器计数器 CTR，避免每批 memcpy 造表 */
            if (ctx->vt == &aes_vtable &&
                (aes_is_ni((const AesCtx *)ctx->ctx_ptr) ||
                 aes_is_arm((const AesCtx *)ctx->ctx_ptr)) &&
                avail >= 128) {
                size_t nblocks = (avail / 16u) & ~(size_t)7u;
                if (nblocks >= 8u) {
                    aes_ctr_xor_blocks((const AesCtx *)ctx->ctx_ptr,
                                      ctx->counter, in + off, out + off,
                                      nblocks);
                    off += nblocks * 16u;
                    ctx->stream_len = 0;
                    continue;
                }
            }
            if (ctx->vt->encrypt_blocks != NULL && bs == 16 && avail >= 256) {
                uint8_t ctrs[256];
                int k;

                for (k = 0; k < 16; k++) {
                    memcpy(ctrs + (size_t)k * 16u, ctx->counter, 16);
                    ctr_inc(ctx->counter, bs);
                }
                ctx->vt->encrypt_blocks(ctx->ctx_ptr, ctrs, ctx->stream, 16);
                cl_xor_bytes(out + off, in + off, ctx->stream, 256);
                off += 256;
                /* ctrs/stream 只是公开计数器与密钥流，不参与清零 */
                ctx->stream_len = 0;
                continue;
            }
            if (ctx->vt->encrypt_blocks != NULL && bs == 16 && avail >= 128) {
                uint8_t ctrs[128];
                int k;

                for (k = 0; k < 8; k++) {
                    memcpy(ctrs + (size_t)k * 16u, ctx->counter, 16);
                    ctr_inc(ctx->counter, bs);
                }
                ctx->vt->encrypt_blocks(ctx->ctx_ptr, ctrs, ctx->stream, 8);
                cl_xor_bytes(out + off, in + off, ctx->stream, 128);
                off += 128;
                ctx->stream_len = 0;
                continue;
            }

            ctx->vt->encrypt_block(ctx->ctx_ptr, ctx->counter, ctx->stream);
            ctr_inc(ctx->counter, bs);
            ctx->stream_len = bs;
        }
        {
            size_t take = CL_MIN(ctx->stream_len - ctx->stream_off, in_len - off);

            for (i = 0; i < take; i++)
                out[off + i] =
                    (uint8_t)(in[off + i] ^ ctx->stream[ctx->stream_off + i]);
            ctx->stream_off += take;
            if (ctx->stream_off >= ctx->stream_len)
                ctx->stream_off = 0;
            off += take;
        }
    }
    return CryptoOK;
}

static int stream_block_update(CryptoCipher *ctx, const uint8_t *in,
                               size_t in_len, uint8_t *out, size_t out_cap,
                               size_t *written)
{
    size_t bs = ctx->block_size;
    size_t out_off = 0;
    size_t keep = (ctx->encrypt || ctx->padding == PaddingNone) ? 0 : bs;
    int rc;

    *written = 0;

    /* 先消化残留缓冲（与原逻辑一致：解密+PKCS7 至少留一块） */
    while (in_len > 0 && ctx->buf_len > 0) {
        size_t take = CL_MIN(sizeof(ctx->buf) - ctx->buf_len, in_len);

        memcpy(ctx->buf + ctx->buf_len, in, take);
        ctx->buf_len += take;
        in += take;
        in_len -= take;

        while (ctx->buf_len >= bs + keep) {
            if (out_off + bs > out_cap)
                return CryptoErrSize;
            rc = block_process_one(ctx, ctx->buf, out + out_off);
            if (rc != CryptoOK)
                return rc;
            memmove(ctx->buf, ctx->buf + bs, ctx->buf_len - bs);
            ctx->buf_len -= bs;
            out_off += bs;
        }
    }

    /* 整块直接批处理，避免每块经 32B 小缓冲 */
    if (ctx->buf_len == 0 && in_len >= bs + keep) {
        size_t nbytes = in_len - keep;
        size_t nblocks = nbytes / bs;
        size_t use = nblocks * bs;

        if (out_off + use > out_cap)
            return CryptoErrSize;
        rc = block_process_many(ctx, in, out + out_off, nblocks);
        if (rc != CryptoOK)
            return rc;
        out_off += use;
        in += use;
        in_len -= use;
    }

    if (in_len > 0) {
        if (ctx->buf_len + in_len > sizeof(ctx->buf))
            return CryptoErrInternal;
        memcpy(ctx->buf + ctx->buf_len, in, in_len);
        ctx->buf_len += in_len;
    }

    *written = out_off;
    return CryptoOK;
}

int crypto_cipher_update(CryptoCipher *ctx, const void *in, size_t in_len,
                         void *out, size_t out_cap, size_t *out_len)
{
    size_t written = 0;
    int rc;

    if (out_len != NULL)
        *out_len = 0;
    if (ctx == NULL || ctx->finalized)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;
    if (in_len > 0 && out == NULL)
        return CryptoErrParam;

    if (in_len > 0)
        ctx->started = 1;

    switch (ctx->mode) {
    case CipherModeECB:
    case CipherModeCBC:
        rc = stream_block_update(ctx, (const uint8_t *)in, in_len,
                                 (uint8_t *)out, out_cap, &written);
        break;

    case CipherModeCTR:
        if (out_cap < in_len)
            return CryptoErrSize;
        rc = stream_ctr_update(ctx, (const uint8_t *)in, in_len,
                               (uint8_t *)out);
        written = in_len;
        break;

    case CipherModeGCM:
        if (out_cap < in_len)
            return CryptoErrSize;
        rc = cl_gcm_stream_update(&ctx->gcm, (const uint8_t *)in, in_len,
                                  (uint8_t *)out);
        written = in_len;
        break;

    default:
        return CryptoErrParam;
    }

    if (rc != CryptoOK)
        return rc;
    if (out_len != NULL)
        *out_len = written;
    return CryptoOK;
}

static int stream_block_final(CryptoCipher *ctx, uint8_t *out, size_t out_cap,
                              size_t *written)
{
    size_t bs = ctx->block_size;
    size_t out_off = 0;
    int rc;

    *written = 0;

    if (ctx->encrypt) {
        if (ctx->padding == PaddingPKCS7) {
            uint8_t padded[32];
            size_t plen;

            if (ctx->buf_len > bs)
                return CryptoErrInternal;
            memcpy(padded, ctx->buf, ctx->buf_len);
            rc = cl_pkcs7_pad(padded, ctx->buf_len, bs, sizeof(padded), &plen);
            if (rc != CryptoOK)
                return rc;
            if (out_cap < plen)
                return CryptoErrSize;
            {
                size_t off;

                for (off = 0; off < plen; off += bs) {
                    rc = block_process_one(ctx, padded + off, out + off);
                    if (rc != CryptoOK) {
                        cl_secure_zero(padded, sizeof(padded));
                        return rc;
                    }
                }
            }
            cl_secure_zero(padded, sizeof(padded));
            ctx->buf_len = 0;
            *written = plen;
            return CryptoOK;
        }

        /* PaddingNone：剩余必须是整块（允许空） */
        if (ctx->buf_len == 0) {
            *written = 0;
            return CryptoOK;
        }
        if (ctx->buf_len % bs != 0)
            return CryptoErrSize;
        if (out_cap < ctx->buf_len)
            return CryptoErrSize;
        {
            size_t off;

            for (off = 0; off < ctx->buf_len; off += bs) {
                rc = block_process_one(ctx, ctx->buf + off, out + off);
                if (rc != CryptoOK)
                    return rc;
            }
        }
        *written = ctx->buf_len;
        ctx->buf_len = 0;
        return CryptoOK;
    }

    /* 解密 */
    if (ctx->padding == PaddingPKCS7) {
        uint8_t plain[32];
        size_t plain_len;
        size_t off;

        if (ctx->buf_len == 0 || ctx->buf_len % bs != 0)
            return CryptoErrSize;
        if (ctx->buf_len > sizeof(plain))
            return CryptoErrInternal;
        for (off = 0; off < ctx->buf_len; off += bs) {
            rc = block_process_one(ctx, ctx->buf + off, plain + off);
            if (rc != CryptoOK)
                return rc;
        }
        rc = cl_pkcs7_unpad(plain, ctx->buf_len, bs, &plain_len);
        if (rc != CryptoOK) {
            cl_secure_zero(plain, sizeof(plain));
            return rc;
        }
        if (out_cap < plain_len) {
            cl_secure_zero(plain, sizeof(plain));
            return CryptoErrSize;
        }
        memcpy(out, plain, plain_len);
        cl_secure_zero(plain, sizeof(plain));
        ctx->buf_len = 0;
        *written = plain_len;
        return CryptoOK;
    }

    if (ctx->buf_len == 0) {
        *written = 0;
        return CryptoOK;
    }
    if (ctx->buf_len % bs != 0)
        return CryptoErrSize;
    if (out_cap < ctx->buf_len)
        return CryptoErrSize;
    {
        size_t off;

        for (off = 0; off < ctx->buf_len; off += bs) {
            rc = block_process_one(ctx, ctx->buf + off, out + off);
            if (rc != CryptoOK)
                return rc;
            out_off += bs;
        }
    }
    ctx->buf_len = 0;
    *written = out_off;
    return CryptoOK;
}

int crypto_cipher_final(CryptoCipher *ctx, void *out, size_t out_cap,
                        size_t *out_len, uint8_t *tag, size_t tag_cap_or_len,
                        size_t *tag_len)
{
    size_t written = 0;
    int rc;

    if (out_len != NULL)
        *out_len = 0;
    if (tag_len != NULL)
        *tag_len = 0;
    if (ctx == NULL || ctx->finalized)
        return CryptoErrParam;

    switch (ctx->mode) {
    case CipherModeECB:
    case CipherModeCBC:
        if (out == NULL &&
            ((ctx->encrypt && ctx->padding == PaddingPKCS7) ||
             ctx->buf_len > 0))
            return CryptoErrParam;
        rc = stream_block_final(ctx, (uint8_t *)out, out_cap, &written);
        break;

    case CipherModeCTR:
        written = 0;
        rc = CryptoOK;
        break;

    case CipherModeGCM:
        written = 0;
        if (ctx->encrypt) {
            size_t tlen;

            if (tag == NULL || tag_cap_or_len == 0)
                return CryptoErrParam;
            tlen = CL_MIN(tag_cap_or_len, (size_t)16);
            if (tlen < 4)
                return CryptoErrParam;
            rc = cl_gcm_stream_final_encrypt(&ctx->gcm, tag, tlen);
            if (rc == CryptoOK && tag_len != NULL)
                *tag_len = tlen;
        } else {
            if (tag == NULL || tag_cap_or_len == 0)
                return CryptoErrParam;
            rc = cl_gcm_stream_final_decrypt(&ctx->gcm, tag, tag_cap_or_len);
        }
        break;

    default:
        return CryptoErrParam;
    }

    if (rc != CryptoOK)
        return rc;
    ctx->finalized = 1;
    if (out_len != NULL)
        *out_len = written;
    return CryptoOK;
}

void crypto_cipher_free(CryptoCipher *ctx)
{
    if (ctx == NULL)
        return;
    cl_secure_zero(ctx, sizeof(*ctx));
    free(ctx);
}

int crypto_cipher_encrypt(SymmetricAlgorithm algorithm,
                          const CipherParams *params,
                          const void *key, size_t key_len,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len,
                          uint8_t *tag, size_t tag_cap, size_t *tag_len)
{
    CryptoCipher *ctx = NULL;
    size_t written = 0;
    size_t total = 0;
    size_t flen = 0;
    int rc;

    if (out_len != NULL)
        *out_len = 0;
    if (tag_len != NULL)
        *tag_len = 0;
    if (out == NULL)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;

    rc = crypto_cipher_init(&ctx, algorithm, params, key, key_len, 1);
    if (rc != CryptoOK)
        return rc;

    rc = crypto_cipher_update(ctx, in, in_len, out, out_cap, &written);
    if (rc != CryptoOK)
        goto done;
    total = written;

    {
        uint8_t *fout = (out != NULL) ? (uint8_t *)out + total : NULL;
        size_t fcap = (out_cap > total) ? out_cap - total : 0;

        rc = crypto_cipher_final(ctx, fout, fcap, &flen, tag, tag_cap, tag_len);
        if (rc != CryptoOK)
            goto done;
        total += flen;
    }

    if (out_len != NULL)
        *out_len = total;

done:
    crypto_cipher_free(ctx);
    return rc;
}

int crypto_cipher_decrypt(SymmetricAlgorithm algorithm,
                          const CipherParams *params,
                          const void *key, size_t key_len,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len,
                          const uint8_t *tag, size_t tag_len)
{
    CryptoCipher *ctx = NULL;
    size_t written = 0;
    size_t total = 0;
    size_t flen = 0;
    int rc;

    if (out_len != NULL)
        *out_len = 0;
    if (out == NULL)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;

    rc = crypto_cipher_init(&ctx, algorithm, params, key, key_len, 0);
    if (rc != CryptoOK)
        return rc;

    rc = crypto_cipher_update(ctx, in, in_len, out, out_cap, &written);
    if (rc != CryptoOK)
        goto done;
    total = written;

    {
        uint8_t *fout = (out != NULL) ? (uint8_t *)out + total : NULL;
        size_t fcap = (out_cap > total) ? out_cap - total : 0;

        rc = crypto_cipher_final(ctx, fout, fcap, &flen,
                                 (uint8_t *)tag, tag_len, NULL);
        if (rc != CryptoOK) {
            /* GCM 认证失败：不能把未经验证的明文留给调用方 */
            if (ctx->mode == CipherModeGCM && total > 0)
                cl_secure_zero(out, total);
            goto done;
        }
        total += flen;
    }

    if (out_len != NULL)
        *out_len = total;

done:
    crypto_cipher_free(ctx);
    return rc;
}
