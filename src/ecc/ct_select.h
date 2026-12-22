#ifndef CRYPTOLIB_ECC_CT_SELECT_H
#define CRYPTOLIB_ECC_CT_SELECT_H

#include <stddef.h>
#include <stdint.h>

/*
 * out = tab[idx]，每项 item 字节，共 n 项。
 * 总是读完整个表，访问的地址和执行的指令都与 idx 无关。
 * item 只支持 64 / 96 / 144（P-256·SM2 / P-384 / P-521 的仿射点）。
 */
void cl_ct_select(void *out, const void *tab, size_t item, uint32_t n,
                  uint32_t idx);

#endif /* CRYPTOLIB_ECC_CT_SELECT_H */
