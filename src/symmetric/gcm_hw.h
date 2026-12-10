#ifndef CRYPTOLIB_GCM_HW_H
#define CRYPTOLIB_GCM_HW_H

#include <stddef.h>
#include <stdint.h>

/* 若支持 PCLMULQDQ 返回 1 */
int cl_gcm_clmul_available(void);

/*
 * Intel CLMUL GHASH 乘法（输入/输出均为 byte-swap 后的域内表示）。
 * 对应 Shay Gueron 白皮书示例；与 NIST 字节序通过 bswap 互转。
 */
void cl_gcm_clmul_mul(uint64_t *y_hi, uint64_t *y_lo,
                      uint64_t h_hi, uint64_t h_lo);

/* 多块聚合 GHASH（data 为 NIST 字节序密文/AAD 块） */
void cl_gcm_clmul_update_blocks(uint64_t *y_hi, uint64_t *y_lo,
                                uint64_t h_hi, uint64_t h_lo,
                                const uint8_t *data, size_t nblocks);

#endif /* CRYPTOLIB_GCM_HW_H */
