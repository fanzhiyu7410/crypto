/*
 * SHA-512：x86-64 汇编多块压缩（BMI2 RORX），见 sha512_x64.S。
 * AVX512VL 可用时改用向量化消息调度的变体。
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>

#if defined(__x86_64__) || defined(_M_X64)
#define CL_SHA512_ASM 1
void cl_sha512_blocks_asm(uint64_t state[8], const uint8_t *data, size_t nblocks);
void cl_sha512_blocks_avx512(uint64_t state[8], const uint8_t *data, size_t nblocks);
#endif

/* 轮函数本身依赖 BMI2；向量调度变体额外要求 AVX512VL。 */
static int sha512_use_avx512(void)
{
#if defined(CL_SHA512_ASM)
    uint32_t f = cl_cpu_features();
    return (f & CL_CPU_BMI2) && (f & CL_CPU_AVX512);
#else
    return 0;
#endif
}

static void sha512_blocks(uint64_t h[8], const uint8_t *data, size_t blocks)
{
#if defined(CL_SHA512_ASM)
    if (sha512_use_avx512())
        cl_sha512_blocks_avx512(h, data, blocks);
    else
        cl_sha512_blocks_asm(h, data, blocks);
#else
    (void)h;
    (void)data;
    (void)blocks;
#endif
}

int cl_sha512_compress_hw(uint64_t h[8], const uint8_t block[128])
{
#if defined(CL_SHA512_ASM)
    if (cl_cpu_features() & CL_CPU_BMI2) {
        sha512_blocks(h, block, 1);
        return 1;
    }
#else
    (void)h;
    (void)block;
#endif
    return 0;
}

size_t cl_sha512_update_hw(uint64_t h[8], const uint8_t *data, size_t len)
{
#if defined(CL_SHA512_ASM)
    size_t blocks;

    if (!(cl_cpu_features() & CL_CPU_BMI2) || data == NULL || len < 128)
        return 0;
    blocks = len / 128u;
    sha512_blocks(h, data, blocks);
    return blocks * 128u;
#else
    (void)h;
    (void)data;
    (void)len;
    return 0;
#endif
}
