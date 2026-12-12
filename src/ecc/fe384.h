#ifndef CRYPTOLIB_FE384_H
#define CRYPTOLIB_FE384_H

#include "ecc/ecc.h"

/* 384-bit ????????secp384r1???? Bn ????? */

int fe384_curve_ok(const EccCurve *curve);

int fe384_point_mul(EccPoint *r, const Bn *k, const EccPoint *p,
                    const EccCurve *curve);
int fe384_point_mul_x(Bn *x_out, const Bn *k, const EccPoint *p,
                      const EccCurve *curve);
int fe384_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve);
int fe384_point_mul_g_xy(Bn *x, Bn *y, const Bn *k, const EccCurve *curve);
int fe384_point_mul2(EccPoint *r, const Bn *k1, const EccPoint *p1,
                     const Bn *k2, const EccPoint *p2, const EccCurve *curve);
int fe384_build_g_window(const EccCurve *curve);
void fe384_key_clear(EccKey *key);
int fe384_point_mul_x_key(Bn *x_out, const Bn *k, const EccKey *peer,
                          const EccCurve *curve);
int fe384_mul2_g_key(EccPoint *r, const Bn *k1, const Bn *k2,
                     const EccKey *peer, const EccCurve *curve);

int fe384_order_inv(Bn *r, const Bn *a, const EccCurve *curve);
int fe384_reduce_to_order(Bn *r, const Bn *a, const EccCurve *curve);

#endif /* CRYPTOLIB_FE384_H */
