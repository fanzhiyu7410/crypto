/*
 * ARMv8 AES（Crypto 扩展）：NEON 指令加速 ECB/CBC/CTR。
 * 仅在 aarch64 + HWCAP_AES 时启用；密钥扩展仍用软表。
 */
#include "symmetric/aes_arm.h"
#include "common/cpu.h"

#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>

int cl_aes_arm_available(void)
{
    return (cl_cpu_features() & CL_CPU_ARM_AES) ? 1 : 0;
}

static uint8x16_t load_rk(const uint8_t *rk, int round)
{
    return vld1q_u8(rk + (size_t)round * 16u);
}

void cl_aes_arm_encrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint8x16_t s = vld1q_u8(in);
    int r;
    int rounds = ctx->rounds;

    s = vaeseq_u8(s, load_rk(ctx->rk, 0));
    s = vaesmcq_u8(s);
    for (r = 1; r < rounds - 1; r++) {
        s = vaeseq_u8(s, load_rk(ctx->rk, r));
        s = vaesmcq_u8(s);
    }
    s = vaeseq_u8(s, load_rk(ctx->rk, rounds - 1));
    s = veorq_u8(s, load_rk(ctx->rk, rounds));
    vst1q_u8(out, s);
}

void cl_aes_arm_decrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint8x16_t s = vld1q_u8(in);
    int r;
    int rounds = ctx->rounds;

    /* ARM：用加密轮密钥逆序；AESD 含 AddRoundKey，勿套用 x86 rk_dec */
    s = vaesdq_u8(s, load_rk(ctx->rk, rounds));
    s = vaesimcq_u8(s);
    for (r = rounds - 1; r > 1; r--) {
        s = vaesdq_u8(s, load_rk(ctx->rk, r));
        s = vaesimcq_u8(s);
    }
    s = vaesdq_u8(s, load_rk(ctx->rk, 1));
    s = veorq_u8(s, load_rk(ctx->rk, 0));
    vst1q_u8(out, s);
}

void cl_aes_arm_encrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks)
{
    size_t i;

    for (i = 0; i < nblocks; i++)
        cl_aes_arm_encrypt_block(ctx, in + i * 16u, out + i * 16u);
}

void cl_aes_arm_decrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks)
{
    size_t i;

    for (i = 0; i < nblocks; i++)
        cl_aes_arm_decrypt_block(ctx, in + i * 16u, out + i * 16u);
}

static void ctr_be_inc(uint8_t counter[16])
{
    int i;

    for (i = 15; i >= 0; i--) {
        if (++counter[i] != 0)
            break;
    }
}

static void ctr32_be_inc(uint8_t counter[16])
{
    uint32_t n = ((uint32_t)counter[12] << 24) | ((uint32_t)counter[13] << 16) |
                 ((uint32_t)counter[14] << 8) | (uint32_t)counter[15];

    n++;
    counter[12] = (uint8_t)(n >> 24);
    counter[13] = (uint8_t)(n >> 16);
    counter[14] = (uint8_t)(n >> 8);
    counter[15] = (uint8_t)n;
}

void cl_aes_arm_ctr32_xor(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i;
    uint8_t ks[16];

    for (i = 0; i < nblocks; i++) {
        uint8x16_t x;

        cl_aes_arm_encrypt_block(ctx, counter, ks);
        ctr32_be_inc(counter);
        x = veorq_u8(vld1q_u8(in + i * 16u), vld1q_u8(ks));
        vst1q_u8(out + i * 16u, x);
    }
}

void cl_aes_arm_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i;
    uint8_t ks[16];

    for (i = 0; i < nblocks; i++) {
        uint8x16_t x;

        cl_aes_arm_encrypt_block(ctx, counter, ks);
        ctr_be_inc(counter);
        x = veorq_u8(vld1q_u8(in + i * 16u), vld1q_u8(ks));
        vst1q_u8(out + i * 16u, x);
    }
}

void cl_aes_arm_cbc_encrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    size_t i;
    uint8x16_t prev = vld1q_u8(iv);

    for (i = 0; i < nblocks; i++) {
        uint8_t tmp[16];
        uint8x16_t x = veorq_u8(vld1q_u8(in + i * 16u), prev);

        vst1q_u8(tmp, x);
        cl_aes_arm_encrypt_block(ctx, tmp, out + i * 16u);
        prev = vld1q_u8(out + i * 16u);
    }
    vst1q_u8(iv, prev);
}

void cl_aes_arm_cbc_decrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    size_t i;
    uint8x16_t prev = vld1q_u8(iv);

    for (i = 0; i < nblocks; i++) {
        uint8_t dec[16];
        uint8x16_t c = vld1q_u8(in + i * 16u);

        cl_aes_arm_decrypt_block(ctx, in + i * 16u, dec);
        vst1q_u8(out + i * 16u, veorq_u8(vld1q_u8(dec), prev));
        prev = c;
    }
    vst1q_u8(iv, prev);
}

#else /* !aarch64 */

int cl_aes_arm_available(void)
{
    return 0;
}

void cl_aes_arm_encrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
    (void)ctx;
    (void)in;
    (void)out;
}

void cl_aes_arm_decrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
    (void)ctx;
    (void)in;
    (void)out;
}

void cl_aes_arm_encrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks)
{
    (void)ctx;
    (void)in;
    (void)out;
    (void)nblocks;
}

void cl_aes_arm_decrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks)
{
    (void)ctx;
    (void)in;
    (void)out;
    (void)nblocks;
}

void cl_aes_arm_ctr32_xor(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks)
{
    (void)ctx;
    (void)counter;
    (void)in;
    (void)out;
    (void)nblocks;
}

void cl_aes_arm_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks)
{
    (void)ctx;
    (void)counter;
    (void)in;
    (void)out;
    (void)nblocks;
}

void cl_aes_arm_cbc_encrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    (void)ctx;
    (void)iv;
    (void)in;
    (void)out;
    (void)nblocks;
}

void cl_aes_arm_cbc_decrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    (void)ctx;
    (void)iv;
    (void)in;
    (void)out;
    (void)nblocks;
}

#endif
