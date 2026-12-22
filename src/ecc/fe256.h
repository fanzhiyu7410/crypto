#ifndef CRYPTOLIB_FE256_H
#define CRYPTOLIB_FE256_H

#include "ecc/ecc.h"

/* 256-bit 素数域紧凑路径（secp256r1 / sm2p256v1）：避开 Bn 大对象拷贝 */

int fe256_curve_ok(const EccCurve *curve);
/* 1 在曲线上，0 不在，-1 该曲线不走本文件（调用方用通用实现） */
int fe256_on_curve(const Bn *x, const Bn *y, const EccCurve *curve);

int fe256_point_mul(EccPoint *r, const Bn *k, const EccPoint *p,
                    const EccCurve *curve);
/* ECDH：只输出仿射 x（跳过 y） */
int fe256_point_mul_x(Bn *x_out, const Bn *k, const EccPoint *p,
                      const EccCurve *curve);
int fe256_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve);
/* 直接完成 fe256 仿射化，避免退回通用 32 位域求逆 */
int fe256_point_mul_g_xy(Bn *x, Bn *y, const Bn *k, const EccCurve *curve);
int fe256_point_mul2(EccPoint *r, const Bn *k1, const EccPoint *p1,
                     const Bn *k2, const EccPoint *p2, const EccCurve *curve);
int fe256_build_g_window(const EccCurve *curve);
void fe256_key_clear(EccKey *key);
/* 复用 peer 公钥 comb 的 ECDH/验签热路径 */
int fe256_point_mul_x_key(Bn *x_out, const Bn *k, const EccKey *peer,
                          const EccCurve *curve);
int fe256_mul2_g_key(EccPoint *r, const Bn *k1, const Bn *k2,
                     const EccKey *peer, const EccCurve *curve);

/* 阶 n 上：r = a^{-1} mod n（普通域）；失败返回 -1 */
int fe256_order_inv(Bn *r, const Bn *a, const EccCurve *curve);
/* 阶 n 上：r = (a·b) mod n（普通域）；失败返回 -1 */
int fe256_order_mul(Bn *r, const Bn *a, const Bn *b, const EccCurve *curve);
/* 阶 n 上：r = (a+b) mod n；失败返回 -1 */
int fe256_order_add(Bn *r, const Bn *a, const Bn *b, const EccCurve *curve);
/* SM2：取 (1+d)^{-1} mod n，并缓存在 key 上。失败返回 -1。 */
int fe256_sm2_inv_1pd(Bn *out, const EccKey *key);
/* 将 0≤a<p 的域元素约到 mod n（P-256/SM2 上通常至多一次减 n） */
int fe256_reduce_to_order(Bn *r, const Bn *a, const EccCurve *curve);

/* t = (d + x̄_self·r) mod n，t2 = (t·x̄_peer) mod n。输入须已 < n。 */
int fe256_sm2_kap_scalars(Bn *t, Bn *t2, const Bn *d, const Bn *r,
                          const Bn *xbar_self, const Bn *xbar_peer,
                          const EccCurve *curve);

/* SM2 KAP: shared = [t]PB + [t2]RB。长期点复用 comb，临时点首次走奇数窗。 */
int fe256_kap_shared(EccPoint *r, const Bn *t, const Bn *t2,
                     const EccKey *pb, const EccKey *rb,
                     const EccCurve *curve);

#endif /* CRYPTOLIB_FE256_H */
