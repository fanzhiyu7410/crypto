#ifndef CRYPTOLIB_COMMON_MEM_H
#define CRYPTOLIB_COMMON_MEM_H

#include <stddef.h>
#include <stdint.h>

/*
 * 安全清零: 用编译屏障（或 volatile 写入）防止编译器优化掉。
 * p 为 NULL 时不做任何事。
 */
void cl_secure_zero(void *p, size_t n);

/*
 * 常量时间比较: 返回 0 表示相等, 非 0 表示不等。
 * 比较时长只与 n 有关, 与内容无关。
 */
int cl_ct_memcmp(const void *a, const void *b, size_t n);

/* out[i] = a[i] ^ b[i]；x86_64 上走 SSE2 */
void cl_xor_bytes(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t n);

#endif /* CRYPTOLIB_COMMON_MEM_H */
