/*
 * SM3：BMI2 x64 汇编单流压缩（自研）。
 * SSSE3 辅助调度实测不优于标量，已停用。
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>
#include <stddef.h>

#if defined(__x86_64__) || defined(_M_X64)
#define CL_SM3_ASM 1
void cl_sm3_blocks_asm(uint32_t state[8], const uint8_t *data, size_t nblocks);
#endif

int cl_sm3_compress_hw(uint32_t v[8], const uint8_t block[64])
{
#if defined(CL_SM3_ASM)
    if (cl_cpu_features() & CL_CPU_BMI2) {
        cl_sm3_blocks_asm(v, block, 1);
        return 1;
    }
#else
    (void)v;
    (void)block;
#endif
    return 0;
}

size_t cl_sm3_update_hw(uint32_t v[8], const uint8_t *data, size_t len)
{
    size_t blocks;

    if (data == NULL || len < 64)
        return 0;
    blocks = len / 64u;

#if defined(CL_SM3_ASM)
    if (cl_cpu_features() & CL_CPU_BMI2) {
        cl_sm3_blocks_asm(v, data, blocks);
        return blocks * 64u;
    }
#else
    (void)v;
    (void)blocks;
#endif
    return 0;
}
