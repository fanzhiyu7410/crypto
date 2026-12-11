#ifndef CRYPTOLIB_CPU_H
#define CRYPTOLIB_CPU_H

#include <stdint.h>

#define CL_CPU_AESNI  (1u << 0)
#define CL_CPU_SHANI  (1u << 1)
#define CL_CPU_PCLMUL (1u << 2)
#define CL_CPU_SSSE3  (1u << 3)
#define CL_CPU_AVX2   (1u << 4)
#define CL_CPU_BMI2   (1u << 5)
#define CL_CPU_ADX    (1u << 6)
#define CL_CPU_AVX512 (1u << 7)
#define CL_CPU_VAES   (1u << 8)
#define CL_CPU_VPCLMUL (1u << 9)
#define CL_CPU_AVX512IFMA (1u << 10)
#define CL_CPU_GFNI   (1u << 11)
#define CL_CPU_AVX512BW (1u << 12)

/* 惰性探测并缓存；非 x86 恒为 0。可被 override 覆盖。 */
uint32_t cl_cpu_features(void);

/* 始终返回本机探测结果（不受 override 影响） */
uint32_t cl_cpu_features_native(void);

/*
 * 覆盖 cl_cpu_features 返回值（供 benchmark / 测试）。
 * enabled=0 恢复自动探测；enabled!=0 时返回 features。
 */
void cl_cpu_features_override(int enabled, uint32_t features);

/* bench 强制全关 ISA 时为 1（override 开启且 features==0） */
int cl_cpu_soft_forced(void);

#endif /* CRYPTOLIB_CPU_H */
