#ifndef CRYPTOLIB_AES_GCM_ARM_H
#define CRYPTOLIB_AES_GCM_ARM_H

#include <stddef.h>
#include <stdint.h>

/* nwin 以 128 字节计；counter 传入首块所用值，返回下一块的值 */
void cl_aes_arm_ctr32_kernel(const uint8_t *rk, int nr, uint8_t counter[16],
                             const uint8_t *in, uint8_t *out, size_t nwin);
void cl_aes_arm_ctr32_kernel_eor3(const uint8_t *rk, int nr,
                                  uint8_t counter[16], const uint8_t *in,
                                  uint8_t *out, size_t nwin);
void cl_aes_arm_gcm_kernel(const uint8_t *rk, int nr, uint8_t counter[16],
                           const uint8_t *in, uint8_t *out, size_t nwin,
                           uint64_t *y_hi, uint64_t *y_lo, const uint64_t *ph,
                           const uint64_t *pl, int encrypt);
void cl_aes_arm_gcm_kernel_eor3(const uint8_t *rk, int nr, uint8_t counter[16],
                                const uint8_t *in, uint8_t *out, size_t nwin,
                                uint64_t *y_hi, uint64_t *y_lo,
                                const uint64_t *ph, const uint64_t *pl,
                                int encrypt);

/* 按 CPU 特征选择上面的 CTR 内核 */
void cl_aes_arm_ctr32_win(const uint8_t *rk, int nr, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nwin);

#endif /* CRYPTOLIB_AES_GCM_ARM_H */
