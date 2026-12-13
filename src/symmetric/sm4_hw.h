#ifndef CRYPTOLIB_SM4_HW_H
#define CRYPTOLIB_SM4_HW_H

#include <stddef.h>
#include <stdint.h>

/* 加速路径可用（向量 S 盒或 T 表；无 SM4 ISA）。soft_forced 时为 0 */
int cl_sm4_hw_available(void);

/* 当前加速路径名称，供 benchmark 打印 */
const char *cl_sm4_accel_name(void);

/* 批量加密：soft_forced→标量 S 盒；x64 上 8/16 块优先 AVX2 向量 S 盒，其余 T 表 */
void cl_sm4_crypt_blocks(const uint32_t rk[32], const uint8_t *in, uint8_t *out,
                         size_t nblocks);

#if defined(__x86_64__) || defined(_M_X64)
void cl_sm4_crypt1_asm(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt4_asm(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt8_asm(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
#endif

/* SM4 S 盒经 AES 仿射等价的 NEON 实现（需 HWCAP_AES；其他平台为桩） */
int cl_sm4_neon_available(void);
void cl_sm4_crypt4_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt8_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt16_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out);

#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
void cl_sm4_crypt8_gfni(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt16_gfni(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt16_gfni512(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt8_aesni(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt16_aesni(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
/* 单块：XMM GFNI（无 AVX-512 时半字节仿射线性层）/ AES-NI 仿射。 */
void cl_sm4_crypt1_gfni(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt1_gfni512(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
void cl_sm4_crypt1_aesni(const uint32_t rk[32], const uint8_t *in, uint8_t *out);
#endif

#endif /* CRYPTOLIB_SM4_HW_H */
