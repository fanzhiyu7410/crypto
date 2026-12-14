#ifndef CRYPTOLIB_X25519_FE64_H
#define CRYPTOLIB_X25519_FE64_H

#include <stdint.h>

/* x86：BMI2+ADX 汇编为 1；其它 64 位且支持 __int128 的 C 实现为 1；否则走 fe51。 */
int x25519_fe64_available(void);

/* Montgomery 阶梯，域元素为 4×64 位（2^256 ≡ 38）。 */
void x25519_scalarmult_fe64(uint8_t q[32], const uint8_t n[32],
                            const uint8_t p[32]);

/* fe51 后端（curve25519.c），供 fe64 软/硬差分测试。 */
void x25519_scalarmult_fe51(uint8_t *q, const uint8_t *n, const uint8_t *p);

#endif
