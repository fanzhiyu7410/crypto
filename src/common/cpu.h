#ifndef CRYPTOLIB_CPU_H
#define CRYPTOLIB_CPU_H

#include <stdint.h>

#define CL_CPU_AESNI (1u << 0)
#define CL_CPU_SHANI (1u << 1)

/* 惰性探测并缓存；非 x86 恒为 0 */
uint32_t cl_cpu_features(void);

#endif /* CRYPTOLIB_CPU_H */
