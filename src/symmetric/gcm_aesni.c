/*
 * AES-NI / VAES + PCLMUL：GCM 热路径。
 * 优先 VAES + VPCLMUL（512B 窗）；其余走 AES-NI 8 路流水。
 */
#include "symmetric/cipher_internal.h"
#include "symmetric/aes_vaes.h"
#include "symmetric/gcm_hw.h"
#include "common/common.h"

static size_t gcm_aesni_bulk128(const AesCtx *ctx, uint8_t counter[16],
                                const uint8_t *in, uint8_t *out, size_t len,
                                uint64_t *y_hi, uint64_t *y_lo,
                                const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                                const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                                int encrypt)
{
    size_t n = len - (len % 128u);

    if (n == 0)
        return 0;

#if defined(__x86_64__) || defined(_M_X64)
    /*
     * asm 哈希的是上一窗；解密时上一窗密文在 in 里，若 in/out 重叠则已被
     * 明文覆盖。此时按 L1 友好的小段先 GHASH 再 CTR。
     */
    if (!encrypt && out < in + n && in < out + n) {
        size_t off = 0;

        while (off < n) {
            size_t m = CL_MIN(n - off, (size_t)4096u);

            cl_gcm_clmul_update_blocks(y_hi, y_lo, h_pow_hi, h_pow_lo,
                                       in + off, m / 16u);
            cl_aesni_ctr32_xor_n(ctx->rk, ctx->rounds, counter, in + off,
                                 out + off, m / 16u);
            off += m;
        }
    } else {
        ClAesGcmBlk8 p;

        p.rk = ctx->rk;
        p.in = in;
        p.out = out;
        p.counter = counter;
        p.y_hi = y_hi;
        p.y_lo = y_lo;
        p.pow_hi = h_pow_hi;
        p.pow_lo = h_pow_lo;
        p.rounds = ctx->rounds;
        p.encrypt = encrypt;
        p.hash_src = NULL;
        p.nbytes = n;
        cl_aesni_gcm_crypt8(&p);
    }
#else
    {
        size_t off = 0;
        while (off + 128u <= n) {
            if (!encrypt)
                cl_gcm_clmul_update_blocks(y_hi, y_lo, h_pow_hi, h_pow_lo,
                                           in + off, 8);
            aes_ctr32_xor_blocks(ctx, counter, in + off, out + off, 8);
            if (encrypt)
                cl_gcm_clmul_update_blocks(y_hi, y_lo, h_pow_hi, h_pow_lo,
                                           out + off, 8);
            off += 128u;
        }
    }
#endif
    return n;
}

size_t cl_gcm_aesni_crypt(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t len,
                          uint64_t *y_hi, uint64_t *y_lo,
                          const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                          const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                          int encrypt)
{
    size_t off = 0;

    if (ctx == NULL || !aes_is_ni(ctx) || !cl_gcm_clmul_available())
        return 0;

#if defined(__x86_64__) || defined(_M_X64)
    if (cl_aes_vaes_gcm_available() && len >= 256u) {
        off = cl_aes_vaes_gcm_crypt(ctx, counter, in, out, len, y_hi, y_lo,
                                    h_pow_hi, h_pow_lo, encrypt);
    }
#endif
    if (off < len) {
        size_t m = gcm_aesni_bulk128(ctx, counter, in + off, out + off,
                                     len - off, y_hi, y_lo, h_pow_hi, h_pow_lo,
                                     encrypt);
        off += m;
    }
    return off;
}
