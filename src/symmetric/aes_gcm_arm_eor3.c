/* 与 aes_gcm_arm.c 同一内核，按 +sha3 编译；只能在 CL_CPU_ARM_SHA3 下调用 */
#if defined(__aarch64__)

#include <stddef.h>
#include <stdint.h>

#include "symmetric/aes_gcm_arm.h"

#define KN_EOR3 1
#define KN_NAME(n) n##_eor3
#include "symmetric/aes_gcm_arm_kernel.inc"

#else
typedef int cl_aes_gcm_arm_eor3_unused;
#endif
