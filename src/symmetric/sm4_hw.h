#ifndef CRYPTOLIB_SM4_HW_H
#define CRYPTOLIB_SM4_HW_H

#include <stddef.h>
#include <stdint.h>

/* 保留接口：当前无 SSSE3 专用路径，恒为 0 */
int cl_sm4_hw_available(void);

/* T 表批量加密（软件优化，非 ISA） */
void cl_sm4_crypt_blocks(const uint32_t rk[32], const uint8_t *in, uint8_t *out,
                         size_t nblocks);

#endif /* CRYPTOLIB_SM4_HW_H */
