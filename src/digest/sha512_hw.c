/*
 * SHA-512: x86-64 BMI2 + AVX2/AVX512 (sha512_x86.c); AArch64 asm (sha512_arm64.S) or
 * ARMv8.2-SHA512 ISA (sha512_armv8.c, runtime-gated).
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
#define CL_SHA512_X86_ASM 1
#define SHA512_X86_NEED (CL_CPU_BMI2 | CL_CPU_AVX2)
#endif

#if defined(__aarch64__)
#define CL_SHA512_ARM_ASM 1
void cl_sha512_blocks_arm(uint64_t state[8], const uint8_t *data, size_t nblocks);
#endif

static void sha512_blocks(uint64_t h[8], const uint8_t *data, size_t blocks)
{
#if defined(CL_SHA512_X86_ASM)
    uint32_t feat = cl_cpu_features();

    if (feat & CL_CPU_AVX512)
        cl_sha512_blocks_avx512(h, data, blocks);
    else
        cl_sha512_blocks_avx2(h, data, blocks);
#elif defined(CL_SHA512_ARM_ASM)
    if (cl_sha512_armv8_available())
        cl_sha512_armv8_blocks(h, data, blocks);
    else
        cl_sha512_blocks_arm(h, data, blocks);
#else
    (void)h;
    (void)data;
    (void)blocks;
#endif
}

int cl_sha512_compress_hw(uint64_t h[8], const uint8_t block[128])
{
#if defined(CL_SHA512_X86_ASM)
    if ((cl_cpu_features() & SHA512_X86_NEED) == SHA512_X86_NEED) {
        sha512_blocks(h, block, 1);
        return 1;
    }
#elif defined(CL_SHA512_ARM_ASM)
    if (!cl_cpu_soft_forced()) {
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
#if defined(CL_SHA512_X86_ASM)
    size_t blocks;

    if ((cl_cpu_features() & SHA512_X86_NEED) != SHA512_X86_NEED || data == NULL || len < 128)
        return 0;
    blocks = len / 128u;
    sha512_blocks(h, data, blocks);
    return blocks * 128u;
#elif defined(CL_SHA512_ARM_ASM)
    size_t blocks;

    if (cl_cpu_soft_forced() || data == NULL || len < 128)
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
