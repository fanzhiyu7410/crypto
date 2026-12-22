#ifndef CRYPTOLIB_MODINV64_H
#define CRYPTOLIB_MODINV64_H

/*
 * 常数时间模逆（Bernstein–Yang safegcd，half-delta divsteps，每批 59 步）。
 *   r = a^{-1} mod m，m 为奇数且 gcd(a, m) = 1，0 <= a < m。
 *   返回 0 成功；gcd(a, m) != 1（含 a == 0）时返回 -1 且 r 无意义
 *   （a == 0 时 r = 0）。r 可与 a 同址。
 * nw = 64-bit 肢数，支持 4（256 位）、6（384 位）、9（521 位）。
 * 迭代次数只取决于 nw；没有依赖 a 的分支或查表。
 */
#include <stdint.h>

#if defined(__SIZEOF_INT128__)
#define CL_HAVE_MODINV64 1
int cl_modinv64(uint64_t *r, const uint64_t *a, const uint64_t *m, int nw);
#else
#define CL_HAVE_MODINV64 0
#endif

#endif /* CRYPTOLIB_MODINV64_H */
