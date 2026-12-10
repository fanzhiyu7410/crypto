#ifndef CRYPTOLIB_CIPHER_INTERNAL_H
#define CRYPTOLIB_CIPHER_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "cryptolib.h"

#define AES_MAX_ROUND_KEYS 60
#define AES_BLOCK_SIZE 16

typedef struct {
    uint8_t rk[AES_MAX_ROUND_KEYS * 4];
    int rounds;
} AesCtx;

typedef struct {
    uint32_t rk[32];
} Sm4Ctx;

typedef struct {
    size_t block_size;
    void (*encrypt_block)(const void *ctx, const uint8_t *in, uint8_t *out);
    void (*decrypt_block)(const void *ctx, const uint8_t *in, uint8_t *out);
} BlockCipherVTable;

extern const BlockCipherVTable aes_vtable;
extern const BlockCipherVTable sm4_vtable;

void aes_set_key(AesCtx *ctx, const uint8_t *key, size_t key_len);
void sm4_set_key(Sm4Ctx *ctx, const uint8_t *key);

void cipher_ecb_encrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len);
void cipher_ecb_decrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len);
void cipher_cbc_encrypt(const BlockCipherVTable *vt, const void *ctx,
                        const uint8_t *iv, uint8_t *buf, size_t len);
void cipher_cbc_decrypt(const BlockCipherVTable *vt, const void *ctx,
                        const uint8_t *iv, uint8_t *buf, size_t len);
void cipher_ctr_crypt(const BlockCipherVTable *vt, const void *ctx,
                      const uint8_t *iv, uint8_t *buf, size_t len);

int cl_pkcs7_pad(uint8_t *buf, size_t len, size_t block, size_t cap,
                 size_t *out_len);
int cl_pkcs7_unpad(uint8_t *buf, size_t len, size_t block, size_t *out_len);

int cl_gcm_encrypt(const BlockCipherVTable *vt, const void *ctx,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *in, size_t in_len,
                   uint8_t *out,
                   uint8_t *tag, size_t tag_len);

int cl_gcm_decrypt(const BlockCipherVTable *vt, const void *ctx,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *in, size_t in_len,
                   uint8_t *out,
                   const uint8_t *tag, size_t tag_len);

#endif /* CRYPTOLIB_CIPHER_INTERNAL_H */
