#ifndef CRYPTOLIB_X25519_FE64_H
#define CRYPTOLIB_X25519_FE64_H

#include <stdint.h>

/* BMI2+ADX 且本目标编进了 fe64 汇编时为 1，否则走 fe51 阶梯。 */
int x25519_fe64_available(void);

/* Montgomery 阶梯，域元素为 4×64 位（2^256 ≡ 38）。 */
void x25519_scalarmult_fe64(uint8_t q[32], const uint8_t n[32],
                            const uint8_t p[32]);

#endif
