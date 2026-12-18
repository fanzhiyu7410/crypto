#ifndef CRYPTOLIB_AES_ARM_H
#define CRYPTOLIB_AES_ARM_H

#include "symmetric/cipher_internal.h"

#include <stddef.h>
#include <stdint.h>

int cl_aes_arm_available(void);

void cl_aes_arm_encrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out);
void cl_aes_arm_decrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out);
void cl_aes_arm_encrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks);
void cl_aes_arm_decrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks);

void cl_aes_arm_ctr32_xor(const AesCtx *ctx, uint8_t *restrict counter,
                          const uint8_t *restrict in, uint8_t *restrict out,
                          size_t nblocks);
void cl_aes_arm_ctr_xor(const AesCtx *ctx, uint8_t *restrict counter,
                        const uint8_t *restrict in, uint8_t *restrict out,
                        size_t nblocks);

void cl_aes_arm_cbc_encrypt128(const uint8_t *rk, uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t nblocks);
void cl_aes_arm_cbc_encrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks);
void cl_aes_arm_cbc_decrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks);

#endif /* CRYPTOLIB_AES_ARM_H */
