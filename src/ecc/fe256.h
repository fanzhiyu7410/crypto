#ifndef CRYPTOLIB_FE256_H
#define CRYPTOLIB_FE256_H

#include "ecc/ecc.h"

/* 256-bit 素数域紧凑路径（secp256r1 / sm2p256v1）：避开 Bn 大对象拷贝 */

int fe256_curve_ok(const EccCurve *curve);

int fe256_point_mul(EccPoint *r, const Bn *k, const EccPoint *p,
                    const EccCurve *curve);
int fe256_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve);
int fe256_point_mul2(EccPoint *r, const Bn *k1, const EccPoint *p1,
                     const Bn *k2, const EccPoint *p2, const EccCurve *curve);
int fe256_build_g_window(const EccCurve *curve);

#endif /* CRYPTOLIB_FE256_H */
