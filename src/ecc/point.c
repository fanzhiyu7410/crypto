#include "ecc/ecc.h"

#include "common/mem.h"

#include <string.h>

/*
 * 仿射坐标实现。Jacobian 在 P-521 长标量下出现曲线偏离, 先保证正确性。
 * Z=0 表示无穷远; 有限点保持 Z=1。
 */

static int field_mul(Bn *r, const Bn *a, const Bn *b, const Bn *p)
{
    Bn t;

    if (bn_mul(&t, a, b) != 0)
        return -1;
    return bn_mod(r, &t, p);
}

static int field_sqr(Bn *r, const Bn *a, const Bn *p)
{
    return field_mul(r, a, a, p);
}

void ecc_point_set_infinity(EccPoint *p)
{
    bn_init(&p->x);
    bn_init(&p->y);
    bn_init(&p->z);
}

int ecc_point_is_infinity(const EccPoint *p)
{
    return bn_is_zero(&p->z);
}

int ecc_point_from_affine(EccPoint *out, const Bn *x, const Bn *y,
                          const EccCurve *curve)
{
    if (out == NULL || x == NULL || y == NULL || curve == NULL)
        return CryptoErrParam;
    if (!ecc_point_on_curve(x, y, curve))
        return CryptoErrKey;
    bn_copy(&out->x, x);
    bn_copy(&out->y, y);
    bn_set_u32(&out->z, 1);
    return CryptoOK;
}

int ecc_point_to_affine(Bn *x, Bn *y, const EccPoint *p, const EccCurve *curve)
{
    Bn zinv, z2, z3;

    if (ecc_point_is_infinity(p))
        return CryptoErrKey;

    if (bn_is_one(&p->z)) {
        bn_copy(x, &p->x);
        bn_copy(y, &p->y);
        return CryptoOK;
    }

    if (bn_mod_inverse(&zinv, &p->z, &curve->p) != 0)
        return CryptoErrInternal;
    if (field_sqr(&z2, &zinv, &curve->p) != 0)
        return CryptoErrInternal;
    if (field_mul(&z3, &z2, &zinv, &curve->p) != 0)
        return CryptoErrInternal;
    if (field_mul(x, &p->x, &z2, &curve->p) != 0)
        return CryptoErrInternal;
    if (field_mul(y, &p->y, &z3, &curve->p) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}

int ecc_point_on_curve(const Bn *x, const Bn *y, const EccCurve *curve)
{
    Bn yy, xxx, ax, rhs, t;

    if (bn_cmp(x, &curve->p) >= 0 || bn_cmp(y, &curve->p) >= 0)
        return 0;
    if (field_sqr(&yy, y, &curve->p) != 0)
        return 0;
    if (field_sqr(&t, x, &curve->p) != 0)
        return 0;
    if (field_mul(&xxx, &t, x, &curve->p) != 0)
        return 0;
    if (field_mul(&ax, &curve->a, x, &curve->p) != 0)
        return 0;
    bn_add_mod(&rhs, &xxx, &ax, &curve->p);
    bn_add_mod(&rhs, &rhs, &curve->b, &curve->p);
    return bn_cmp(&yy, &rhs) == 0;
}

int ecc_point_double(EccPoint *r, const EccPoint *p, const EccCurve *curve)
{
    Bn xx, lam, num, den, deninv, t;
    const Bn *mod = &curve->p;

    if (ecc_point_is_infinity(p) || bn_is_zero(&p->y)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }

    /* lam = (3*x^2 + a) / (2*y) */
    if (field_sqr(&xx, &p->x, mod) != 0)
        return CryptoErrInternal;
    bn_add_mod(&num, &xx, &xx, mod);
    bn_add_mod(&num, &num, &xx, mod);
    bn_add_mod(&num, &num, &curve->a, mod);

    bn_add_mod(&den, &p->y, &p->y, mod);
    if (bn_mod_inverse(&deninv, &den, mod) != 0)
        return CryptoErrInternal;
    if (field_mul(&lam, &num, &deninv, mod) != 0)
        return CryptoErrInternal;

    /* x3 = lam^2 - 2*x */
    if (field_sqr(&t, &lam, mod) != 0)
        return CryptoErrInternal;
    bn_add_mod(&xx, &p->x, &p->x, mod);
    bn_sub_mod(&r->x, &t, &xx, mod);

    /* y3 = lam*(x - x3) - y */
    bn_sub_mod(&t, &p->x, &r->x, mod);
    if (field_mul(&t, &lam, &t, mod) != 0)
        return CryptoErrInternal;
    bn_sub_mod(&r->y, &t, &p->y, mod);
    bn_set_u32(&r->z, 1);
    return CryptoOK;
}

int ecc_point_add(EccPoint *r, const EccPoint *p, const EccPoint *q,
                  const EccCurve *curve)
{
    Bn lam, num, den, deninv, t, nx, ny;
    const Bn *mod = &curve->p;

    if (ecc_point_is_infinity(p)) {
        *r = *q;
        return CryptoOK;
    }
    if (ecc_point_is_infinity(q)) {
        *r = *p;
        return CryptoOK;
    }

    if (bn_cmp(&p->x, &q->x) == 0) {
        Bn ysum;

        bn_add_mod(&ysum, &p->y, &q->y, mod);
        if (bn_is_zero(&ysum)) {
            ecc_point_set_infinity(r);
            return CryptoOK;
        }
        return ecc_point_double(r, p, curve);
    }

    /* lam = (y2 - y1) / (x2 - x1) */
    bn_sub_mod(&num, &q->y, &p->y, mod);
    bn_sub_mod(&den, &q->x, &p->x, mod);
    if (bn_mod_inverse(&deninv, &den, mod) != 0)
        return CryptoErrInternal;
    if (field_mul(&lam, &num, &deninv, mod) != 0)
        return CryptoErrInternal;

    /* x3 = lam^2 - x1 - x2 */
    if (field_sqr(&t, &lam, mod) != 0)
        return CryptoErrInternal;
    bn_sub_mod(&t, &t, &p->x, mod);
    bn_sub_mod(&nx, &t, &q->x, mod);

    /* y3 = lam*(x1 - x3) - y1 */
    bn_sub_mod(&t, &p->x, &nx, mod);
    if (field_mul(&t, &lam, &t, mod) != 0)
        return CryptoErrInternal;
    bn_sub_mod(&ny, &t, &p->y, mod);

    bn_copy(&r->x, &nx);
    bn_copy(&r->y, &ny);
    bn_set_u32(&r->z, 1);
    return CryptoOK;
}

int ecc_point_mul(EccPoint *r, const Bn *k, const EccPoint *p,
                  const EccCurve *curve)
{
    EccPoint acc, base, tmp;
    int bits;
    int i;

    if (bn_is_zero(k) || ecc_point_is_infinity(p)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }

    ecc_point_set_infinity(&acc);
    base = *p;
    /* 确保底数是仿射 Z=1 */
    if (!bn_is_one(&base.z) && !bn_is_zero(&base.z)) {
        Bn x, y;

        if (ecc_point_to_affine(&x, &y, &base, curve) != CryptoOK)
            return CryptoErrInternal;
        bn_copy(&base.x, &x);
        bn_copy(&base.y, &y);
        bn_set_u32(&base.z, 1);
    }

    bits = bn_bitlen(k);
    for (i = bits - 1; i >= 0; i--) {
        if (ecc_point_double(&tmp, &acc, curve) != CryptoOK)
            return CryptoErrInternal;
        acc = tmp;
        if (bn_get_bit(k, i)) {
            if (ecc_point_add(&tmp, &acc, &base, curve) != CryptoOK)
                return CryptoErrInternal;
            acc = tmp;
        }
    }
    *r = acc;
    cl_secure_zero(&base, sizeof(base));
    cl_secure_zero(&tmp, sizeof(tmp));
    return CryptoOK;
}

int ecc_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve)
{
    EccPoint g;
    int rc;

    bn_copy(&g.x, &curve->gx);
    bn_copy(&g.y, &curve->gy);
    bn_set_u32(&g.z, 1);
    rc = ecc_point_mul(r, k, &g, curve);
    cl_secure_zero(&g, sizeof(g));
    return rc;
}
