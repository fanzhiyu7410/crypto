/*
 * ARMv8 AES-CTR / AES-GCM：基线内核（+crypto）与运行时分派。
 * 有 SHA3 扩展时改用 aes_gcm_arm_eor3.c 中的同一内核。
 */
#include "symmetric/aes_arm.h"
#include "symmetric/gcm_hw.h"
#include "common/common.h"
#include "common/cpu.h"

#if defined(__aarch64__)

#include "symmetric/aes_gcm_arm.h"

#define KN_NAME(n) n
#include "symmetric/aes_gcm_arm_kernel.inc"

static int arm_use_eor3(void)
{
    return (cl_cpu_features() & CL_CPU_ARM_SHA3) != 0;
}

/* counter = 首块所用值；nwin 个 128B 窗，仅低 32 位进位 */
void cl_aes_arm_ctr32_win(const uint8_t *rk, int nr, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nwin)
{
    if (arm_use_eor3())
        cl_aes_arm_ctr32_kernel_eor3(rk, nr, counter, in, out, nwin);
    else
        cl_aes_arm_ctr32_kernel(rk, nr, counter, in, out, nwin);
}

size_t cl_gcm_arm_crypt(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t len,
                        uint64_t *y_hi, uint64_t *y_lo,
                        const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                        const uint64_t h_pow_lo[CL_GCM_H_POWERS], int encrypt)
{
    size_t nwin = len / 128u;
    uint32_t c;

    if (ctx == NULL || nwin == 0 || !aes_is_arm(ctx) ||
        !cl_gcm_clmul_available())
        return 0;
    /* GcmStream 存“上次已用”，内核要“首块所用” */
    c = cl_load_be32(counter + 12);
    cl_store_be32(counter + 12, c + 1u);
    if (arm_use_eor3())
        cl_aes_arm_gcm_kernel_eor3(ctx->rk, ctx->rounds, counter, in, out, nwin,
                                   y_hi, y_lo, h_pow_hi, h_pow_lo, encrypt);
    else
        cl_aes_arm_gcm_kernel(ctx->rk, ctx->rounds, counter, in, out, nwin,
                              y_hi, y_lo, h_pow_hi, h_pow_lo, encrypt);
    c = cl_load_be32(counter + 12);
    cl_store_be32(counter + 12, c - 1u);
    return nwin * 128u;
}

#else

/* 非 aarch64：gcm.c 无条件引用，返回 0 走其他路径 */
size_t cl_gcm_arm_crypt(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t len,
                        uint64_t *y_hi, uint64_t *y_lo,
                        const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                        const uint64_t h_pow_lo[CL_GCM_H_POWERS], int encrypt)
{
    (void)ctx;
    (void)counter;
    (void)in;
    (void)out;
    (void)len;
    (void)y_hi;
    (void)y_lo;
    (void)h_pow_hi;
    (void)h_pow_lo;
    (void)encrypt;
    return 0;
}

#endif
