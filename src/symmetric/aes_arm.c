/*
 * ARMv8 AES（Crypto 扩展）：NEON 指令加速 ECB/CBC/CTR。
 * 仅在 aarch64 + HWCAP_AES 时启用；密钥扩展仍用软表。
 *
 * 热路径：8 路 round-major 交织（掩盖 AESE 延迟）；CBC 加密链留寄存器。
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

static void aes_arm_enc8(const AesCtx *ctx, uint8x16_t b[8]);
static void aes_arm_dec8(const AesCtx *ctx, uint8x16_t b[8]);
static void aes_arm_enc4(const AesCtx *ctx, uint8x16_t b[4]);
static void aes_arm_dec4(const AesCtx *ctx, uint8x16_t b[4]);

static uint8x16_t aes_arm_enc1(const AesCtx *ctx, uint8x16_t s)
{
    int r;
    int rounds = ctx->rounds;

    s = vaeseq_u8(s, load_rk(ctx->rk, 0));
    s = vaesmcq_u8(s);
    for (r = 1; r < rounds - 1; r++) {
        s = vaeseq_u8(s, load_rk(ctx->rk, r));
        s = vaesmcq_u8(s);
    }
    s = vaeseq_u8(s, load_rk(ctx->rk, rounds - 1));
    return veorq_u8(s, load_rk(ctx->rk, rounds));
}

static uint8x16_t aes_arm_dec1(const AesCtx *ctx, uint8x16_t s)
{
    int r;
    int rounds = ctx->rounds;

    s = vaesdq_u8(s, load_rk(ctx->rk, rounds));
    for (r = rounds - 1; r >= 1; r--) {
        s = vaesimcq_u8(s);
        s = vaesdq_u8(s, vaesimcq_u8(load_rk(ctx->rk, r)));
    }
    return veorq_u8(s, load_rk(ctx->rk, 0));
}

void cl_aes_arm_encrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
    vst1q_u8(out, aes_arm_enc1(ctx, vld1q_u8(in)));
}

void cl_aes_arm_decrypt_block(const AesCtx *ctx, const uint8_t *in, uint8_t *out)
{
    vst1q_u8(out, aes_arm_dec1(ctx, vld1q_u8(in)));
}

void cl_aes_arm_encrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks)
{
    size_t i = 0;

    while (i + 8u <= nblocks) {
        uint8x16_t b[8];
        int j;

        for (j = 0; j < 8; j++)
            b[j] = vld1q_u8(in + (i + (size_t)j) * 16u);
        aes_arm_enc8(ctx, b);
        for (j = 0; j < 8; j++)
            vst1q_u8(out + (i + (size_t)j) * 16u, b[j]);
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        uint8x16_t b[4];
        int j;

        for (j = 0; j < 4; j++)
            b[j] = vld1q_u8(in + (i + (size_t)j) * 16u);
        aes_arm_enc4(ctx, b);
        for (j = 0; j < 4; j++)
            vst1q_u8(out + (i + (size_t)j) * 16u, b[j]);
        i += 4u;
    }
    for (; i < nblocks; i++)
        cl_aes_arm_encrypt_block(ctx, in + i * 16u, out + i * 16u);
}

void cl_aes_arm_decrypt_blocks(const AesCtx *ctx, const uint8_t *in, uint8_t *out,
                               size_t nblocks)
{
    size_t i = 0;

    while (i + 8u <= nblocks) {
        uint8x16_t b[8];
        int j;

        for (j = 0; j < 8; j++)
            b[j] = vld1q_u8(in + (i + (size_t)j) * 16u);
        aes_arm_dec8(ctx, b);
        for (j = 0; j < 8; j++)
            vst1q_u8(out + (i + (size_t)j) * 16u, b[j]);
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        uint8x16_t b[4];
        int j;

        for (j = 0; j < 4; j++)
            b[j] = vld1q_u8(in + (i + (size_t)j) * 16u);
        aes_arm_dec4(ctx, b);
        for (j = 0; j < 4; j++)
            vst1q_u8(out + (i + (size_t)j) * 16u, b[j]);
        i += 4u;
    }
    for (; i < nblocks; i++)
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

/* 8 路 round-major：隐藏 AESE/AESMC 延迟 */
static void aes_arm_enc8(const AesCtx *ctx, uint8x16_t b[8])
{
    int r;
    int rounds = ctx->rounds;
    uint8x16_t k;

    for (r = 0; r < rounds - 1; r++) {
        k = load_rk(ctx->rk, r);
        b[0] = vaesmcq_u8(vaeseq_u8(b[0], k));
        b[1] = vaesmcq_u8(vaeseq_u8(b[1], k));
        b[2] = vaesmcq_u8(vaeseq_u8(b[2], k));
        b[3] = vaesmcq_u8(vaeseq_u8(b[3], k));
        b[4] = vaesmcq_u8(vaeseq_u8(b[4], k));
        b[5] = vaesmcq_u8(vaeseq_u8(b[5], k));
        b[6] = vaesmcq_u8(vaeseq_u8(b[6], k));
        b[7] = vaesmcq_u8(vaeseq_u8(b[7], k));
    }
    k = load_rk(ctx->rk, rounds - 1);
    {
        uint8x16_t last = load_rk(ctx->rk, rounds);
        b[0] = veorq_u8(vaeseq_u8(b[0], k), last);
        b[1] = veorq_u8(vaeseq_u8(b[1], k), last);
        b[2] = veorq_u8(vaeseq_u8(b[2], k), last);
        b[3] = veorq_u8(vaeseq_u8(b[3], k), last);
        b[4] = veorq_u8(vaeseq_u8(b[4], k), last);
        b[5] = veorq_u8(vaeseq_u8(b[5], k), last);
        b[6] = veorq_u8(vaeseq_u8(b[6], k), last);
        b[7] = veorq_u8(vaeseq_u8(b[7], k), last);
    }
}

static void aes_arm_enc4(const AesCtx *ctx, uint8x16_t b[4])
{
    int r;
    int rounds = ctx->rounds;
    uint8x16_t k;

    for (r = 0; r < rounds - 1; r++) {
        k = load_rk(ctx->rk, r);
        b[0] = vaesmcq_u8(vaeseq_u8(b[0], k));
        b[1] = vaesmcq_u8(vaeseq_u8(b[1], k));
        b[2] = vaesmcq_u8(vaeseq_u8(b[2], k));
        b[3] = vaesmcq_u8(vaeseq_u8(b[3], k));
    }
    k = load_rk(ctx->rk, rounds - 1);
    {
        uint8x16_t last = load_rk(ctx->rk, rounds);
        b[0] = veorq_u8(vaeseq_u8(b[0], k), last);
        b[1] = veorq_u8(vaeseq_u8(b[1], k), last);
        b[2] = veorq_u8(vaeseq_u8(b[2], k), last);
        b[3] = veorq_u8(vaeseq_u8(b[3], k), last);
    }
}

static void aes_arm_dec8(const AesCtx *ctx, uint8x16_t b[8])
{
    int r;
    int rounds = ctx->rounds;
    uint8x16_t k = load_rk(ctx->rk, rounds);

    b[0] = vaesdq_u8(b[0], k);
    b[1] = vaesdq_u8(b[1], k);
    b[2] = vaesdq_u8(b[2], k);
    b[3] = vaesdq_u8(b[3], k);
    b[4] = vaesdq_u8(b[4], k);
    b[5] = vaesdq_u8(b[5], k);
    b[6] = vaesdq_u8(b[6], k);
    b[7] = vaesdq_u8(b[7], k);
    for (r = rounds - 1; r >= 1; r--) {
        k = vaesimcq_u8(load_rk(ctx->rk, r));
        b[0] = vaesdq_u8(vaesimcq_u8(b[0]), k);
        b[1] = vaesdq_u8(vaesimcq_u8(b[1]), k);
        b[2] = vaesdq_u8(vaesimcq_u8(b[2]), k);
        b[3] = vaesdq_u8(vaesimcq_u8(b[3]), k);
        b[4] = vaesdq_u8(vaesimcq_u8(b[4]), k);
        b[5] = vaesdq_u8(vaesimcq_u8(b[5]), k);
        b[6] = vaesdq_u8(vaesimcq_u8(b[6]), k);
        b[7] = vaesdq_u8(vaesimcq_u8(b[7]), k);
    }
    k = load_rk(ctx->rk, 0);
    b[0] = veorq_u8(b[0], k);
    b[1] = veorq_u8(b[1], k);
    b[2] = veorq_u8(b[2], k);
    b[3] = veorq_u8(b[3], k);
    b[4] = veorq_u8(b[4], k);
    b[5] = veorq_u8(b[5], k);
    b[6] = veorq_u8(b[6], k);
    b[7] = veorq_u8(b[7], k);
}

static void aes_arm_dec4(const AesCtx *ctx, uint8x16_t b[4])
{
    int r;
    int rounds = ctx->rounds;
    uint8x16_t k = load_rk(ctx->rk, rounds);

    b[0] = vaesdq_u8(b[0], k);
    b[1] = vaesdq_u8(b[1], k);
    b[2] = vaesdq_u8(b[2], k);
    b[3] = vaesdq_u8(b[3], k);
    for (r = rounds - 1; r >= 1; r--) {
        k = vaesimcq_u8(load_rk(ctx->rk, r));
        b[0] = vaesdq_u8(vaesimcq_u8(b[0]), k);
        b[1] = vaesdq_u8(vaesimcq_u8(b[1]), k);
        b[2] = vaesdq_u8(vaesimcq_u8(b[2]), k);
        b[3] = vaesdq_u8(vaesimcq_u8(b[3]), k);
    }
    k = load_rk(ctx->rk, 0);
    b[0] = veorq_u8(b[0], k);
    b[1] = veorq_u8(b[1], k);
    b[2] = veorq_u8(b[2], k);
    b[3] = veorq_u8(b[3], k);
}

/* GCM CTR32：先 +1 再加密（与 aes_ctr32_xor_ni / gcm_fill_ctr32 一致） */
static void ctr32_fill8(uint8_t counter[16], uint8x16_t ctrs[8])
{
    uint32_t n = ((uint32_t)counter[12] << 24) | ((uint32_t)counter[13] << 16) |
                 ((uint32_t)counter[14] << 8) | (uint32_t)counter[15];
    uint32x4_t base = vreinterpretq_u32_u8(vld1q_u8(counter));
    int i;

    for (i = 0; i < 8; i++) {
        uint32_t ni = ++n;
        /* LE 上 lane3 = 字节 12..15；计数器按大端存放 */
        ctrs[i] = vreinterpretq_u8_u32(
            vsetq_lane_u32(__builtin_bswap32(ni), base, 3));
    }
    counter[12] = (uint8_t)(n >> 24);
    counter[13] = (uint8_t)(n >> 16);
    counter[14] = (uint8_t)(n >> 8);
    counter[15] = (uint8_t)n;
}

void cl_aes_arm_ctr32_xor(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i = 0;

    while (i + 8u <= nblocks) {
        uint8x16_t b[8];
        int j;

        ctr32_fill8(counter, b);
        aes_arm_enc8(ctx, b);
        for (j = 0; j < 8; j++) {
            uint8x16_t x = veorq_u8(vld1q_u8(in + (i + (size_t)j) * 16u), b[j]);
            vst1q_u8(out + (i + (size_t)j) * 16u, x);
        }
        i += 8u;
    }
    for (; i < nblocks; i++) {
        uint8x16_t ks;
        uint8x16_t x;

        ctr32_be_inc(counter);
        ks = aes_arm_enc1(ctx, vld1q_u8(counter));
        x = veorq_u8(vld1q_u8(in + i * 16u), ks);
        vst1q_u8(out + i * 16u, x);
    }
}

static void ctr_fill8(uint8_t counter[16], uint8x16_t ctrs[8])
{
    int i;

    for (i = 0; i < 8; i++) {
        ctrs[i] = vld1q_u8(counter);
        ctr_be_inc(counter);
    }
}

void cl_aes_arm_ctr_xor(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks)
{
    size_t i = 0;

    while (i + 8u <= nblocks) {
        uint8x16_t b[8];
        int j;

        ctr_fill8(counter, b);
        aes_arm_enc8(ctx, b);
        for (j = 0; j < 8; j++) {
            uint8x16_t x = veorq_u8(vld1q_u8(in + (i + (size_t)j) * 16u), b[j]);
            vst1q_u8(out + (i + (size_t)j) * 16u, x);
        }
        i += 8u;
    }
    for (; i < nblocks; i++) {
        uint8x16_t ks = aes_arm_enc1(ctx, vld1q_u8(counter));
        uint8x16_t x;

        ctr_be_inc(counter);
        x = veorq_u8(vld1q_u8(in + i * 16u), ks);
        vst1q_u8(out + i * 16u, x);
    }
}

void cl_aes_arm_cbc_encrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    size_t i;
    uint8x16_t prev = vld1q_u8(iv);

    /* CBC 加密串行依赖；链留寄存器，避免每块经内存中转 */
    for (i = 0; i < nblocks; i++) {
        prev = aes_arm_enc1(ctx, veorq_u8(vld1q_u8(in + i * 16u), prev));
        vst1q_u8(out + i * 16u, prev);
    }
    vst1q_u8(iv, prev);
}

void cl_aes_arm_cbc_decrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    size_t i = 0;
    uint8x16_t prev = vld1q_u8(iv);

    while (i + 8u <= nblocks) {
        uint8x16_t c[8];
        uint8x16_t b[8];
        int j;

        for (j = 0; j < 8; j++) {
            c[j] = vld1q_u8(in + (i + (size_t)j) * 16u);
            b[j] = c[j];
        }
        aes_arm_dec8(ctx, b);
        vst1q_u8(out + i * 16u, veorq_u8(b[0], prev));
        for (j = 1; j < 8; j++)
            vst1q_u8(out + (i + (size_t)j) * 16u, veorq_u8(b[j], c[j - 1]));
        prev = c[7];
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        uint8x16_t c[4];
        uint8x16_t b[4];
        int j;

        for (j = 0; j < 4; j++) {
            c[j] = vld1q_u8(in + (i + (size_t)j) * 16u);
            b[j] = c[j];
        }
        aes_arm_dec4(ctx, b);
        vst1q_u8(out + i * 16u, veorq_u8(b[0], prev));
        for (j = 1; j < 4; j++)
            vst1q_u8(out + (i + (size_t)j) * 16u, veorq_u8(b[j], c[j - 1]));
        prev = c[3];
        i += 4u;
    }
    for (; i < nblocks; i++) {
        uint8x16_t c = vld1q_u8(in + i * 16u);
        uint8x16_t d = aes_arm_dec1(ctx, c);

        vst1q_u8(out + i * 16u, veorq_u8(d, prev));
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
