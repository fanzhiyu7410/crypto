/*
 * AES-NI + PCLMUL：GCM CTR32 与 GHASH 同批处理，去掉中间计数器缓冲。
 */
#include "symmetric/cipher_internal.h"
#include "symmetric/gcm_hw.h"
#include "common/common.h"

#include <string.h>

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
        if (encrypt)
            cl_gcm_clmul_update_blocks(y_hi, y_lo, h_pow_hi, h_pow_lo,
                                       out + off, 8);
        else
            cl_gcm_clmul_update_blocks(y_hi, y_lo, h_pow_hi, h_pow_lo,
                                       in + off, 8);
        off += 128u;
    }
    return off;
}
