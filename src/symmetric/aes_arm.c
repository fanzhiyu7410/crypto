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

/*
 * 大端 128 位计数器：整字 rev64 后 lane0=高 64、lane1=低 64。
 * 常规路径 8 个计数器独立向量加（无标量逐字节进位），
 * 仅当低 64 位加 8 会溢出时回退到逐字节递增。
 * 加密当前值..+7，出口 counter = 原值+8（下一未用）。
 */
static void ctr_fill8(uint8_t counter[16], uint8x16_t ctrs[8])
{
    static const uint64_t inc[9][2] = {
        { 0, 0 }, { 0, 1 }, { 0, 2 }, { 0, 3 }, { 0, 4 },
        { 0, 5 }, { 0, 6 }, { 0, 7 }, { 0, 8 }
    };
    uint64x2_t base = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(counter)));
    uint64_t lo = vgetq_lane_u64(base, 1);
    int i;

    if (lo > UINT64_MAX - 8u) {
        for (i = 0; i < 8; i++) {
            ctrs[i] = vld1q_u8(counter);
            ctr_be_inc(counter);
        }
        return;
    }
    for (i = 0; i < 8; i++) {
        uint64x2_t n = vaddq_u64(base, vld1q_u64(inc[i]));
        ctrs[i] = vreinterpretq_u8_u64(vrev64q_u8(vreinterpretq_u8_u64(n)));
    }
    {
        uint64x2_t n = vaddq_u64(base, vld1q_u64(inc[8]));
        vst1q_u8(counter,
                 vreinterpretq_u8_u64(vrev64q_u8(vreinterpretq_u8_u64(n))));
    }
}

/*
 * GCM CTR32：先 +1 再加密，只递增末 32 位（大端）。
 * 入口 = 上次已用；本批 +1..+8，出口 = 最后已用（+8）。
 * 无 32 位缠绕时 rev64 低 64 位独立加（与 ctr_fill8 同构）。
 */
static void ctr32_fill8(uint8_t counter[16], uint8x16_t ctrs[8])
{
    static const uint64_t inc[8][2] = {
        {0, 1}, {0, 2}, {0, 3}, {0, 4}, {0, 5}, {0, 6}, {0, 7}, {0, 8},
    };
    uint64x2_t base = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(counter)));
    uint32_t c32 = (uint32_t)vgetq_lane_u64(base, 1);
    int i;

    if (c32 > UINT32_MAX - 8u) {
        const uint32x4_t one = vsetq_lane_u32(1u, vdupq_n_u32(0), 3);
        uint32x4_t ctr =
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(counter)));

        for (i = 0; i < 8; i++) {
            ctr = vaddq_u32(ctr, one);
            ctrs[i] =
                vreinterpretq_u8_u32(vrev32q_u8(vreinterpretq_u8_u32(ctr)));
        }
        vst1q_u8(counter,
                 vreinterpretq_u8_u32(vrev32q_u8(vreinterpretq_u8_u32(ctr))));
        return;
    }
    for (i = 0; i < 8; i++) {
        uint64x2_t n = vaddq_u64(base, vld1q_u64(inc[i]));
        ctrs[i] = vreinterpretq_u8_u64(vrev64q_u8(vreinterpretq_u8_u64(n)));
    }
    vst1q_u8(counter, ctrs[7]);
}

void cl_aes_arm_ctr32_xor(const AesCtx *ctx, uint8_t *restrict counter,
                          const uint8_t *restrict in, uint8_t *restrict out,
                          size_t nblocks)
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

void cl_aes_arm_ctr_xor(const AesCtx *ctx, uint8_t *restrict counter,
                        const uint8_t *restrict in, uint8_t *restrict out,
                        size_t nblocks)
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

/* CBC 加密：轮密钥一次预载，避免每块每轮从内存重取 */
static uint8x16_t aes_arm_enc1_rk(const uint8x16_t *rk, int rounds, uint8x16_t s)
{
    int r;

    s = vaesmcq_u8(vaeseq_u8(s, rk[0]));
    for (r = 1; r < rounds - 1; r++)
        s = vaesmcq_u8(vaeseq_u8(s, rk[r]));
    s = vaeseq_u8(s, rk[rounds - 1]);
    return veorq_u8(s, rk[rounds]);
}

void cl_aes_arm_cbc_encrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    size_t i;
    int r;
    int rounds = ctx->rounds;
    uint8x16_t rk[15];
    uint8x16_t prev = vld1q_u8(iv);

    for (r = 0; r <= rounds; r++)
        rk[r] = load_rk(ctx->rk, r);

    /* AES-128/256：展开 + 软件流水（加密当前块时预取下一块） */
    if (rounds == 10) {
        uint8x16_t nin;

        if (nblocks == 0)
            goto cbc_enc_done;
        nin = vld1q_u8(in);
        for (i = 0; i + 1u < nblocks; i++) {
            uint8x16_t s = veorq_u8(nin, prev);
            uint8x16_t nxt;

            if (i + 2u < nblocks)
                __builtin_prefetch(in + (i + 2u) * 16u, 0, 3);
            nxt = vld1q_u8(in + (i + 1u) * 16u);

            s = vaesmcq_u8(vaeseq_u8(s, rk[0]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[1]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[2]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[3]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[4]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[5]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[6]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[7]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[8]));
            s = vaeseq_u8(s, rk[9]);
            prev = veorq_u8(s, rk[10]);
            vst1q_u8(out + i * 16u, prev);
            nin = nxt;
        }
        {
            uint8x16_t s = veorq_u8(nin, prev);

            s = vaesmcq_u8(vaeseq_u8(s, rk[0]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[1]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[2]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[3]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[4]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[5]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[6]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[7]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[8]));
            s = vaeseq_u8(s, rk[9]);
            prev = veorq_u8(s, rk[10]);
            vst1q_u8(out + (nblocks - 1u) * 16u, prev);
        }
    } else if (rounds == 14) {
        uint8x16_t nin;

        if (nblocks == 0)
            goto cbc_enc_done;
        nin = vld1q_u8(in);
        for (i = 0; i + 1u < nblocks; i++) {
            uint8x16_t s = veorq_u8(nin, prev);
            uint8x16_t nxt = vld1q_u8(in + (i + 1u) * 16u);

            s = vaesmcq_u8(vaeseq_u8(s, rk[0]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[1]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[2]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[3]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[4]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[5]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[6]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[7]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[8]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[9]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[10]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[11]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[12]));
            s = vaeseq_u8(s, rk[13]);
            prev = veorq_u8(s, rk[14]);
            vst1q_u8(out + i * 16u, prev);
            nin = nxt;
        }
        {
            uint8x16_t s = veorq_u8(nin, prev);

            s = vaesmcq_u8(vaeseq_u8(s, rk[0]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[1]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[2]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[3]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[4]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[5]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[6]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[7]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[8]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[9]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[10]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[11]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[12]));
            s = vaeseq_u8(s, rk[13]);
            prev = veorq_u8(s, rk[14]);
            vst1q_u8(out + (nblocks - 1u) * 16u, prev);
        }
    } else {
        for (i = 0; i < nblocks; i++) {
            prev = aes_arm_enc1_rk(rk, rounds,
                                   veorq_u8(vld1q_u8(in + i * 16u), prev));
            vst1q_u8(out + i * 16u, prev);
        }
    }
cbc_enc_done:
    vst1q_u8(iv, prev);
}

/* 解密轮密钥：中间轮预做 InvMixColumns，与 aes_arm_dec8 语义一致 */
static void aes_arm_dec8_rk(const uint8x16_t *dk, const uint8x16_t *rk0,
                            const uint8x16_t *rkl, int rounds, uint8x16_t b[8])
{
    int r;

    b[0] = vaesdq_u8(b[0], *rkl);
    b[1] = vaesdq_u8(b[1], *rkl);
    b[2] = vaesdq_u8(b[2], *rkl);
    b[3] = vaesdq_u8(b[3], *rkl);
    b[4] = vaesdq_u8(b[4], *rkl);
    b[5] = vaesdq_u8(b[5], *rkl);
    b[6] = vaesdq_u8(b[6], *rkl);
    b[7] = vaesdq_u8(b[7], *rkl);
    for (r = rounds - 1; r >= 1; r--) {
        uint8x16_t k = dk[r];

        b[0] = vaesdq_u8(vaesimcq_u8(b[0]), k);
        b[1] = vaesdq_u8(vaesimcq_u8(b[1]), k);
        b[2] = vaesdq_u8(vaesimcq_u8(b[2]), k);
        b[3] = vaesdq_u8(vaesimcq_u8(b[3]), k);
        b[4] = vaesdq_u8(vaesimcq_u8(b[4]), k);
        b[5] = vaesdq_u8(vaesimcq_u8(b[5]), k);
        b[6] = vaesdq_u8(vaesimcq_u8(b[6]), k);
        b[7] = vaesdq_u8(vaesimcq_u8(b[7]), k);
    }
    b[0] = veorq_u8(b[0], *rk0);
    b[1] = veorq_u8(b[1], *rk0);
    b[2] = veorq_u8(b[2], *rk0);
    b[3] = veorq_u8(b[3], *rk0);
    b[4] = veorq_u8(b[4], *rk0);
    b[5] = veorq_u8(b[5], *rk0);
    b[6] = veorq_u8(b[6], *rk0);
    b[7] = veorq_u8(b[7], *rk0);
}

static void aes_arm_dec4_rk(const uint8x16_t *dk, const uint8x16_t *rk0,
                            const uint8x16_t *rkl, int rounds, uint8x16_t b[4])
{
    int r;

    b[0] = vaesdq_u8(b[0], *rkl);
    b[1] = vaesdq_u8(b[1], *rkl);
    b[2] = vaesdq_u8(b[2], *rkl);
    b[3] = vaesdq_u8(b[3], *rkl);
    for (r = rounds - 1; r >= 1; r--) {
        uint8x16_t k = dk[r];

        b[0] = vaesdq_u8(vaesimcq_u8(b[0]), k);
        b[1] = vaesdq_u8(vaesimcq_u8(b[1]), k);
        b[2] = vaesdq_u8(vaesimcq_u8(b[2]), k);
        b[3] = vaesdq_u8(vaesimcq_u8(b[3]), k);
    }
    b[0] = veorq_u8(b[0], *rk0);
    b[1] = veorq_u8(b[1], *rk0);
    b[2] = veorq_u8(b[2], *rk0);
    b[3] = veorq_u8(b[3], *rk0);
}

void cl_aes_arm_cbc_decrypt(const AesCtx *ctx, uint8_t iv[16], const uint8_t *in,
                            uint8_t *out, size_t nblocks)
{
    size_t i = 0;
    int r;
    int rounds = ctx->rounds;
    uint8x16_t prev = vld1q_u8(iv);
    uint8x16_t rk0 = load_rk(ctx->rk, 0);
    uint8x16_t rkl = load_rk(ctx->rk, rounds);
    uint8x16_t dk[15];

    for (r = 1; r < rounds; r++)
        dk[r] = vaesimcq_u8(load_rk(ctx->rk, r));

    /* AES-128：8 路完全展开，轮密钥常驻 */
    if (rounds == 10) {
        while (i + 8u <= nblocks) {
            uint8x16_t c0, c1, c2, c3, c4, c5, c6, c7;
            uint8x16_t b0, b1, b2, b3, b4, b5, b6, b7;

            c0 = b0 = vld1q_u8(in + (i + 0) * 16u);
            c1 = b1 = vld1q_u8(in + (i + 1) * 16u);
            c2 = b2 = vld1q_u8(in + (i + 2) * 16u);
            c3 = b3 = vld1q_u8(in + (i + 3) * 16u);
            c4 = b4 = vld1q_u8(in + (i + 4) * 16u);
            c5 = b5 = vld1q_u8(in + (i + 5) * 16u);
            c6 = b6 = vld1q_u8(in + (i + 6) * 16u);
            c7 = b7 = vld1q_u8(in + (i + 7) * 16u);
#define DEC_RND(k)                                                             \
            do {                                                               \
                b0 = vaesdq_u8(vaesimcq_u8(b0), (k));                          \
                b1 = vaesdq_u8(vaesimcq_u8(b1), (k));                          \
                b2 = vaesdq_u8(vaesimcq_u8(b2), (k));                          \
                b3 = vaesdq_u8(vaesimcq_u8(b3), (k));                          \
                b4 = vaesdq_u8(vaesimcq_u8(b4), (k));                          \
                b5 = vaesdq_u8(vaesimcq_u8(b5), (k));                          \
                b6 = vaesdq_u8(vaesimcq_u8(b6), (k));                          \
                b7 = vaesdq_u8(vaesimcq_u8(b7), (k));                          \
            } while (0)
            b0 = vaesdq_u8(b0, rkl);
            b1 = vaesdq_u8(b1, rkl);
            b2 = vaesdq_u8(b2, rkl);
            b3 = vaesdq_u8(b3, rkl);
            b4 = vaesdq_u8(b4, rkl);
            b5 = vaesdq_u8(b5, rkl);
            b6 = vaesdq_u8(b6, rkl);
            b7 = vaesdq_u8(b7, rkl);
            DEC_RND(dk[9]);
            DEC_RND(dk[8]);
            DEC_RND(dk[7]);
            DEC_RND(dk[6]);
            DEC_RND(dk[5]);
            DEC_RND(dk[4]);
            DEC_RND(dk[3]);
            DEC_RND(dk[2]);
            DEC_RND(dk[1]);
#undef DEC_RND
            b0 = veorq_u8(b0, rk0);
            b1 = veorq_u8(b1, rk0);
            b2 = veorq_u8(b2, rk0);
            b3 = veorq_u8(b3, rk0);
            b4 = veorq_u8(b4, rk0);
            b5 = veorq_u8(b5, rk0);
            b6 = veorq_u8(b6, rk0);
            b7 = veorq_u8(b7, rk0);
            vst1q_u8(out + (i + 0) * 16u, veorq_u8(b0, prev));
            vst1q_u8(out + (i + 1) * 16u, veorq_u8(b1, c0));
            vst1q_u8(out + (i + 2) * 16u, veorq_u8(b2, c1));
            vst1q_u8(out + (i + 3) * 16u, veorq_u8(b3, c2));
            vst1q_u8(out + (i + 4) * 16u, veorq_u8(b4, c3));
            vst1q_u8(out + (i + 5) * 16u, veorq_u8(b5, c4));
            vst1q_u8(out + (i + 6) * 16u, veorq_u8(b6, c5));
            vst1q_u8(out + (i + 7) * 16u, veorq_u8(b7, c6));
            prev = c7;
            i += 8u;
        }
    }

    while (i + 8u <= nblocks) {
        uint8x16_t c[8];
        uint8x16_t b[8];
        int j;

        for (j = 0; j < 8; j++) {
            c[j] = vld1q_u8(in + (i + (size_t)j) * 16u);
            b[j] = c[j];
        }
        aes_arm_dec8_rk(dk, &rk0, &rkl, rounds, b);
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
        aes_arm_dec4_rk(dk, &rk0, &rkl, rounds, b);
        vst1q_u8(out + i * 16u, veorq_u8(b[0], prev));
        for (j = 1; j < 4; j++)
            vst1q_u8(out + (i + (size_t)j) * 16u, veorq_u8(b[j], c[j - 1]));
        prev = c[3];
        i += 4u;
    }
    for (; i < nblocks; i++) {
        uint8x16_t c = vld1q_u8(in + i * 16u);
        uint8x16_t d = vaesdq_u8(c, rkl);

        for (r = rounds - 1; r >= 1; r--)
            d = vaesdq_u8(vaesimcq_u8(d), dk[r]);
        d = veorq_u8(d, rk0);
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

void cl_aes_arm_ctr32_xor(const AesCtx *ctx, uint8_t *restrict counter,
                          const uint8_t *restrict in, uint8_t *restrict out,
                          size_t nblocks)
{
    (void)ctx;
    (void)counter;
    (void)in;
    (void)out;
    (void)nblocks;
}

void cl_aes_arm_ctr_xor(const AesCtx *ctx, uint8_t *restrict counter,
                        const uint8_t *restrict in, uint8_t *restrict out,
                        size_t nblocks)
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
