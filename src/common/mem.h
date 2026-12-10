#ifndef CRYPTOLIB_COMMON_MEM_H
#define CRYPTOLIB_COMMON_MEM_H

#include <stddef.h>

/*
 * 安全清零: 通过 volatile 写入防止编译器优化掉。
 * p 为 NULL 时不做任何事。
 */
void cl_secure_zero(void *p, size_t n);

/*
 * 常量时间比较: 返回 0 表示相等, 非 0 表示不等。
 * 比较时长只与 n 有关, 与内容无关。
 */
int cl_ct_memcmp(const void *a, const void *b, size_t n);

#endif /* CRYPTOLIB_COMMON_MEM_H */
