#include "symmetric/cipher_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

void cipher_ecb_encrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len)
{
    size_t off;
    for (off = 0; off < len; off += vt->block_size)
        vt->encrypt_block(ctx, buf + off, buf + off);
}

void cipher_ecb_decrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len)
{
    size_t off;
    for (off = 0; off < len; off += vt->block_size)
        vt->decrypt_block(ctx, buf + off, buf + off);
}

void cipher_cbc_encrypt(const BlockCipherVTable *vt, const void *ctx,
                        const uint8_t *iv, uint8_t *buf, size_t len)
{
    uint8_t chain[32];
    size_t bs = vt->block_size;
    size_t off;
    size_t i;

    memcpy(chain, iv, bs);
    for (off = 0; off < len; off += bs) {
        for (i = 0; i < bs; i++)
            buf[off + i] ^= chain[i];
        vt->encrypt_block(ctx, buf + off, buf + off);
        memcpy(chain, buf + off, bs);
    }
    cl_secure_zero(chain, sizeof(chain));
}

void cipher_cbc_decrypt(const BlockCipherVTable *vt, const void *ctx,
                        const uint8_t *iv, uint8_t *buf, size_t len)
{
    uint8_t chain[32];
    uint8_t saved[32];
    size_t bs = vt->block_size;
    size_t off;
    size_t i;

    memcpy(chain, iv, bs);
    for (off = 0; off < len; off += bs) {
        memcpy(saved, buf + off, bs);
        vt->decrypt_block(ctx, buf + off, buf + off);
        for (i = 0; i < bs; i++)
            buf[off + i] ^= chain[i];
        memcpy(chain, saved, bs);
    }
    cl_secure_zero(chain, sizeof(chain));
    cl_secure_zero(saved, sizeof(saved));
}

void cipher_ctr_crypt(const BlockCipherVTable *vt, const void *ctx,
                      const uint8_t *iv, uint8_t *buf, size_t len)
{
    uint8_t counter[32];
    uint8_t stream[32];
    size_t bs = vt->block_size;
    size_t off;
    size_t i;

    memcpy(counter, iv, bs);
    for (off = 0; off < len; off += bs) {
        size_t take = CL_MIN(bs, len - off);

        vt->encrypt_block(ctx, counter, stream);
        for (i = 0; i < take; i++)
            buf[off + i] ^= stream[i];

        /* 大端计数器自增, 只作用于块内全部字节 */
        for (i = bs; i > 0; i--) {
            if (++counter[i - 1] != 0)
                break;
        }
    }
    cl_secure_zero(counter, sizeof(counter));
    cl_secure_zero(stream, sizeof(stream));
}

int cl_pkcs7_pad(uint8_t *buf, size_t len, size_t block, size_t cap,
                 size_t *out_len)
{
    size_t pad = block - (len % block);
    size_t i;

    if (cap < len + pad)
        return CryptoErrSize;

    for (i = 0; i < pad; i++)
        buf[len + i] = (uint8_t)pad;
    *out_len = len + pad;
    return CryptoOK;
}

int cl_pkcs7_unpad(uint8_t *buf, size_t len, size_t block, size_t *out_len)
{
    uint8_t pad;
    size_t i;
    uint8_t diff = 0;

    if (len == 0 || len % block != 0)
        return CryptoErrPadding;

    pad = buf[len - 1];
    if (pad == 0 || pad > block)
        return CryptoErrPadding;

    for (i = 0; i < pad; i++)
        diff |= (uint8_t)(buf[len - 1 - i] ^ pad);
    if (diff != 0)
        return CryptoErrPadding;

    *out_len = len - pad;
    return CryptoOK;
}
