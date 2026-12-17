/*
 * ARMv8 SHA-256：可用性探测；块压缩在 sha256_arm64.S。
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>

#if defined(__aarch64__)

int cl_sha256_arm_available(void)
{
    return (cl_cpu_features() & CL_CPU_ARM_SHA2) ? 1 : 0;
}

/* cl_sha256_arm_blocks 由 sha256_arm64.S 提供 */

#else

int cl_sha256_arm_available(void)
{
    return 0;
}

void cl_sha256_arm_blocks(uint32_t state[8], const uint8_t *data, size_t nblocks)
{
    (void)state;
    (void)data;
    (void)nblocks;
}

#endif
