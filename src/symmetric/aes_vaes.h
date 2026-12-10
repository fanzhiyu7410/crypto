#ifndef CRYPTOLIB_AES_VAES_H
#define CRYPTOLIB_AES_VAES_H

#include <stddef.h>
#include <stdint.h>

#include "symmetric/cipher_internal.h"

/* AVX512+VAES 可用 */
int cl_aes_vaes_available(void);

/* CTR32：一次处理整段（优先 16 块 / 256B 步进） */
void cl_aes_vaes_ctr32_xor(const AesCtx *ctx, uint8_t counter[16],
                           const uint8_t *in, uint8_t *out, size_t nblocks);

/* 全宽 BE CTR（cipher CTR 模式） */
void cl_aes_vaes_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                         const uint8_t *in, uint8_t *out, size_t nblocks);

/* VAES+PCLMUL 融合 GCM 可用（需 AVX512/VAES/PCLMUL） */
int cl_aes_vaes_gcm_available(void);

/*
 * GCM：VAES CTR∥上一窗 GHASH（Karatsuba/schoolbook PCLMUL）。
 * 返回已处理字节数（256 对齐；尾部由调用方 AES-NI 补）。
 */
size_t cl_aes_vaes_gcm_crypt(const AesCtx *ctx, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t len,
                             uint64_t *y_hi, uint64_t *y_lo,
                             const uint64_t h_pow_hi[16],
                             const uint64_t h_pow_lo[16], int encrypt);

#endif /* CRYPTOLIB_AES_VAES_H */
