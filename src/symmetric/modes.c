#include "symmetric/cipher_internal.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

void cipher_ecb_encrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len)
{
    size_t bs = vt->block_size;
    size_t nblocks = len / bs;
    size_t off;

    if (vt->encrypt_blocks != NULL && nblocks > 0) {
        vt->encrypt_blocks(ctx, buf, buf, nblocks);
        return;
    }
    for (off = 0; off < len; off += bs)
        vt->encrypt_block(ctx, buf + off, buf + off);
}

void cipher_ecb_decrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len)
{
    size_t bs = vt->block_size;
    size_t nblocks = len / bs;
    size_t off;

    if (vt->decrypt_blocks != NULL && nblocks > 0) {
        vt->decrypt_blocks(ctx, buf, buf, nblocks);
        return;
    }
    for (off = 0; off < len; off += bs)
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
    off = 0;

    if (vt->decrypt_blocks != NULL && bs == 16) {
        for (; off + 128 <= len; off += 128) {
            uint8_t cts[128];
            size_t b;

            memcpy(cts, buf + off, 128);
            vt->decrypt_blocks(ctx, buf + off, buf + off, 8);
            for (i = 0; i < 16; i++)
                buf[off + i] ^= chain[i];
            for (b = 1; b < 8; b++) {
                for (i = 0; i < 16; i++)
                    buf[off + b * 16u + i] ^= cts[(b - 1) * 16u + i];
            }
            memcpy(chain, cts + 112, 16);
            cl_secure_zero(cts, sizeof(cts));
        }
    }

    for (; off < len; off += bs) {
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
    uint8_t stream[256];
    size_t bs = vt->block_size;
    size_t off = 0;
    size_t i;

    memcpy(counter, iv, bs);

    if (vt->encrypt_blocks != NULL && bs == 16) {
        while (off + 256 <= len) {
            uint8_t ctrs[256];
            int k;

            for (k = 0; k < 16; k++) {
                memcpy(ctrs + (size_t)k * 16u, counter, 16);
                for (i = 16; i > 0; i--) {
                    if (++counter[i - 1] != 0)
                        break;
                }
            }
            vt->encrypt_blocks(ctx, ctrs, stream, 16);
            cl_xor_bytes(buf + off, buf + off, stream, 256);
            off += 256;
            cl_secure_zero(ctrs, sizeof(ctrs));
        }
        while (off + 128 <= len) {
            uint8_t ctrs[128];
            int k;

            for (k = 0; k < 8; k++) {
                memcpy(ctrs + (size_t)k * 16u, counter, 16);
                for (i = 16; i > 0; i--) {
                    if (++counter[i - 1] != 0)
                        break;
                }
            }
            vt->encrypt_blocks(ctx, ctrs, stream, 8);
            cl_xor_bytes(buf + off, buf + off, stream, 128);
            off += 128;
            cl_secure_zero(ctrs, sizeof(ctrs));
        }
    }

    for (; off < len; off += bs) {
        size_t take = CL_MIN(bs, len - off);

        vt->encrypt_block(ctx, counter, stream);
        for (i = 0; i < take; i++)
            buf[off + i] ^= stream[i];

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
