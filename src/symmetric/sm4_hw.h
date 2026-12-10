#ifndef CRYPTOLIB_SM4_HW_H
#define CRYPTOLIB_SM4_HW_H

#include <stddef.h>
#include <stdint.h>

/* 加速路径可用（T 表 8 路；无 SM4 ISA）。soft_forced 时为 0 */
int cl_sm4_hw_available(void);

/* 批量加密：soft_forced→标量 S 盒，否则 T 表 8 路 */
void cl_sm4_crypt_blocks(const uint32_t rk[32], const uint8_t *in, uint8_t *out,
                         size_t nblocks);

#endif /* CRYPTOLIB_SM4_HW_H */
