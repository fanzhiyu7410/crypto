#ifndef CRYPTOLIB_CT_TABLE_H
#define CRYPTOLIB_CT_TABLE_H

#include <stdint.h>

#define CL_CT_TABLE_MAX 64 /* 6 位窗口 */

/*
 * out[0..words) = tab[idx * stride + 0..words)，idx < n <= CL_CT_TABLE_MAX。
 * 总是读完全部 n 行，访问的地址与 idx 无关。用于模幂的窗口表。
 * out 要有 stride 个字的空间：words 会向上取整到 8 的倍数。
 */
void cl_ct_table_get(uint64_t *out, const uint64_t *tab, int stride, int words,
                     int n, uint32_t idx);

#endif /* CRYPTOLIB_CT_TABLE_H */
