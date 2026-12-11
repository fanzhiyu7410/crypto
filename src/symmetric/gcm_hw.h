#ifndef CRYPTOLIB_GCM_HW_H
#define CRYPTOLIB_GCM_HW_H

#include <stddef.h>
#include <stdint.h>

/* H^1 .. H^N 预计算表（byte-swap 域；AES-128 VAES 用 16，AES-256 512B 窗用 32） */
#define CL_GCM_H_POWERS 32

/* 若支持 PCLMULQDQ 返回 1 */
int cl_gcm_clmul_available(void);

/*
 * Intel CLMUL GHASH 乘法（输入/输出均为 byte-swap 后的域内表示）。
 * 对应 Shay Gueron 白皮书示例；与 NIST 字节序通过 bswap 互转。
 */
void cl_gcm_clmul_mul(uint64_t *y_hi, uint64_t *y_lo,
                      uint64_t h_hi, uint64_t h_lo);

/* 预计算 H^1..H^8，供多块聚合复用 */
void cl_gcm_clmul_init_powers(uint64_t h_hi, uint64_t h_lo,
                              uint64_t pow_hi[CL_GCM_H_POWERS],
                              uint64_t pow_lo[CL_GCM_H_POWERS]);

/*
 * 多块聚合 GHASH（data 为 NIST 字节序）。
 * 优先按 8/4 块聚合；pow 为 init_powers 结果。
 */
void cl_gcm_clmul_update_blocks(uint64_t *y_hi, uint64_t *y_lo,
                                const uint64_t pow_hi[CL_GCM_H_POWERS],
                                const uint64_t pow_lo[CL_GCM_H_POWERS],
                                const uint8_t *data, size_t nblocks);

#endif /* CRYPTOLIB_GCM_HW_H */
