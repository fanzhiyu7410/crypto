#ifndef CRYPTOLIB_SM4_HW_H
#define CRYPTOLIB_SM4_HW_H

#include <stddef.h>
#include <stdint.h>

/* 加速路径可用（x64 T 表汇编 / C T 表；无 SM4 ISA）。soft_forced 时为 0 */
int cl_sm4_hw_available(void);

/* 批量加密：soft_forced→标量 S 盒，否则 T 表 4/8 路（优先汇编） */
void cl_sm4_crypt_blocks(const uint32_t rk[32], const uint8_t *in, uint8_t *out,
                         size_t nblocks);

#if defined(__x86_64__) || defined(_M_X64)
void cl_sm4_crypt1_asm(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt4_asm(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt8_asm(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
#endif

#endif /* CRYPTOLIB_SM4_HW_H */
