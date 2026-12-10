/*
 * AES-NI + PCLMUL：GCM 热路径优先走 CTR32 汇编，再 GHASH 单次约化聚合。
 */
#include "symmetric/cipher_internal.h"
#include "symmetric/gcm_hw.h"
#include "common/common.h"

size_t cl_gcm_aesni_crypt(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t len,
                          uint64_t *y_hi, uint64_t *y_lo,
                          const uint64_t h_pow_hi[8],
                          const uint64_t h_pow_lo[8], int encrypt)
{
    size_t off = 0;

    if (ctx == NULL || !aes_is_ni(ctx) || !cl_gcm_clmul_available())
        return 0;

    while (off + 128u <= len) {
        aes_ctr32_xor_blocks(ctx, counter, in + off, out + off, 8);
        cl_gcm_clmul_update_blocks(y_hi, y_lo, h_pow_hi, h_pow_lo,
                                   encrypt ? (out + off) : (in + off), 8);
        off += 128u;
    }
    return off;
}
