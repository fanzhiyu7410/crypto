#ifndef CRYPTOLIB_AES_VAES_H
#define CRYPTOLIB_AES_VAES_H

#include <stddef.h>
#include <stdint.h>

#include "symmetric/cipher_internal.h"

/* AVX512+VAES 可用 */
int cl_aes_vaes_available(void);

/* 全 128 位向量计数器需要 AVX512BW 的字节 shuffle */
int cl_aes_vaes_ctr_available(void);

/* ECB：32 块（8×ZMM）一批；返回实际处理的块数（32 的整数倍） */
size_t cl_aes_vaes_ecb_blocks(const AesCtx *ctx, const uint8_t *in,
                             uint8_t *out, size_t nblocks, int decrypt);

/* CTR32：一次处理整段（优先 16 块 / 256B 步进） */
void cl_aes_vaes_ctr32_xor(const AesCtx *ctx, uint8_t counter[16],
                           const uint8_t *in, uint8_t *out, size_t nblocks);

/* 全宽 BE CTR（cipher CTR 模式） */
void cl_aes_vaes_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                         const uint8_t *in, uint8_t *out, size_t nblocks);

/* VAES+PCLMUL 融合 GCM 可用（需 AVX512/VAES/PCLMUL） */
int cl_aes_vaes_gcm_available(void);

/*
 * GCM：VAES CTR∥上一窗 GHASH（VPCLMUL Karatsuba，窗末一次约化）。
 * AES-128：256B 窗；AES-192/256：优先 512B 窗以叠满多余 AES 轮。
 * 返回已处理字节数（256 对齐；尾部由调用方 AES-NI 补）。
 */
size_t cl_aes_vaes_gcm_crypt(const AesCtx *ctx, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t len,
                             uint64_t *y_hi, uint64_t *y_lo,
                             const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                             const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                             int encrypt);

#endif /* CRYPTOLIB_AES_VAES_H */
