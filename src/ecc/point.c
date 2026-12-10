#include "ecc/ecc.h"

#include "common/mem.h"

#include <string.h>

/*
 * Jacobian + Montgomery 域运算（对齐 OpenSSL 等库的主路径思路，自研实现）：
 *   - 点加/倍点在射影坐标下避免每步模逆
 *   - 域乘用 mont_mul；a≡-3 时用更快倍点公式
 *   - 标量乘 4-bit 窗口
 */

static int field_mul_norm(Bn *r, const Bn *a, const Bn *b, const Bn *p)
{
    Bn t;

    if (bn_mul(&t, a, b) != 0)
        return -1;
    return bn_mod(r, &t, p);
}

static int field_sqr_norm(Bn *r, const Bn *a, const Bn *p)
{
    return field_mul_norm(r, a, a, p);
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
    if (field_sqr_norm(&z2, &zinv, &curve->p) != 0)
        return CryptoErrInternal;
    if (field_mul_norm(&z3, &z2, &zinv, &curve->p) != 0)
        return CryptoErrInternal;
    if (field_mul_norm(x, &p->x, &z2, &curve->p) != 0)
        return CryptoErrInternal;
    if (field_mul_norm(y, &p->y, &z3, &curve->p) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}

int ecc_point_on_curve(const Bn *x, const Bn *y, const EccCurve *curve)
{
    Bn yy, xxx, ax, rhs, t;

    if (bn_cmp(x, &curve->p) >= 0 || bn_cmp(y, &curve->p) >= 0)
        return 0;
    if (field_sqr_norm(&yy, y, &curve->p) != 0)
        return 0;
    if (field_sqr_norm(&t, x, &curve->p) != 0)
        return 0;
    if (field_mul_norm(&xxx, &t, x, &curve->p) != 0)
        return 0;
    if (field_mul_norm(&ax, &curve->a, x, &curve->p) != 0)
        return 0;
    bn_add_mod(&rhs, &xxx, &ax, &curve->p);
    bn_add_mod(&rhs, &rhs, &curve->b, &curve->p);
    return bn_cmp(&yy, &rhs) == 0;
}

/* ---- Montgomery Jacobian ---- */

static void jac_set_inf(EccPoint *p)
{
    ecc_point_set_infinity(p);
}

static void point_to_mont(EccPoint *out, const EccPoint *in, const EccCurve *c)
{
    if (ecc_point_is_infinity(in)) {
        jac_set_inf(out);
        return;
    }
    mont_to(&out->x, &in->x, &c->field_mont);
    mont_to(&out->y, &in->y, &c->field_mont);
    mont_to(&out->z, &in->z, &c->field_mont);
}

static void point_from_mont(EccPoint *out, const EccPoint *in, const EccCurve *c)
{
    if (ecc_point_is_infinity(in)) {
        jac_set_inf(out);
        return;
    }
    mont_from(&out->x, &in->x, &c->field_mont);
    mont_from(&out->y, &in->y, &c->field_mont);
    mont_from(&out->z, &in->z, &c->field_mont);
}

static int jac_dbl_mont(EccPoint *r, const EccPoint *p, const EccCurve *c)
{
    const Mont *m = &c->field_mont;
    Bn xx, yy, yyyy, zz, s, t, u, mcoeff, x3, y3, z3;

    if (ecc_point_is_infinity(p) || bn_is_zero(&p->y)) {
        jac_set_inf(r);
        return CryptoOK;
    }

    mont_sqr(&xx, &p->x, m);
    mont_sqr(&yy, &p->y, m);
    mont_sqr(&yyyy, &yy, m);
    mont_sqr(&zz, &p->z, m);

    /* S = 2 * ((X+YY)^2 - XX - YYYY) = 4*X*YY */
    mont_add(&t, &p->x, &yy, m);
    mont_sqr(&t, &t, m);
    mont_sub(&t, &t, &xx, m);
    mont_sub(&t, &t, &yyyy, m);
    mont_add(&s, &t, &t, m);

    if (c->a_is_minus3) {
        /* M = 3*(X+ZZ)*(X-ZZ) */
        mont_add(&t, &p->x, &zz, m);
        mont_sub(&u, &p->x, &zz, m);
        mont_mul(&mcoeff, &t, &u, m);
        mont_add(&t, &mcoeff, &mcoeff, m);
        mont_add(&mcoeff, &t, &mcoeff, m);
    } else {
        /* M = 3*XX + a*ZZ^2 */
        mont_sqr(&t, &zz, m);
        mont_mul(&u, &c->mont_a, &t, m);
        mont_add(&mcoeff, &xx, &xx, m);
        mont_add(&mcoeff, &mcoeff, &xx, m);
        mont_add(&mcoeff, &mcoeff, &u, m);
    }

    /* X3 = M^2 - 2*S */
    mont_sqr(&x3, &mcoeff, m);
    mont_sub(&x3, &x3, &s, m);
    mont_sub(&x3, &x3, &s, m);

    /* Y3 = M*(S-X3) - 8*YYYY */
    mont_sub(&t, &s, &x3, m);
    mont_mul(&y3, &mcoeff, &t, m);
    mont_add(&t, &yyyy, &yyyy, m);
    mont_add(&t, &t, &t, m);
    mont_add(&t, &t, &t, m); /* 8*YYYY */
    mont_sub(&y3, &y3, &t, m);

    /* Z3 = 2*Y*Z */
    mont_mul(&z3, &p->y, &p->z, m);
    mont_add(&z3, &z3, &z3, m);

    bn_copy(&r->x, &x3);
    bn_copy(&r->y, &y3);
    bn_copy(&r->z, &z3);
    return CryptoOK;
}

static int jac_add_mont(EccPoint *r, const EccPoint *p, const EccPoint *q,
                        const EccCurve *c)
{
    const Mont *m = &c->field_mont;
    Bn z1z1, z2z2, u1, u2, s1, s2, h, hh, hhh, rcoeff, v, t, x3, y3, z3;

    if (ecc_point_is_infinity(p)) {
        *r = *q;
        return CryptoOK;
    }
    if (ecc_point_is_infinity(q)) {
        *r = *p;
        return CryptoOK;
    }

    mont_sqr(&z1z1, &p->z, m);
    mont_sqr(&z2z2, &q->z, m);
    mont_mul(&u1, &p->x, &z2z2, m);
    mont_mul(&u2, &q->x, &z1z1, m);
    mont_mul(&t, &q->z, &z2z2, m);
    mont_mul(&s1, &p->y, &t, m);
    mont_mul(&t, &p->z, &z1z1, m);
    mont_mul(&s2, &q->y, &t, m);
    mont_sub(&h, &u2, &u1, m);
    mont_sub(&rcoeff, &s2, &s1, m);

    if (bn_is_zero(&h)) {
        if (bn_is_zero(&rcoeff))
            return jac_dbl_mont(r, p, c);
        jac_set_inf(r);
        return CryptoOK;
    }

    mont_sqr(&hh, &h, m);
    mont_mul(&hhh, &h, &hh, m);
    mont_mul(&v, &u1, &hh, m);

    mont_sqr(&x3, &rcoeff, m);
    mont_sub(&x3, &x3, &hhh, m);
    mont_sub(&x3, &x3, &v, m);
    mont_sub(&x3, &x3, &v, m);

    mont_sub(&t, &v, &x3, m);
    mont_mul(&y3, &rcoeff, &t, m);
    mont_mul(&t, &s1, &hhh, m);
    mont_sub(&y3, &y3, &t, m);

    mont_mul(&z3, &p->z, &q->z, m);
    mont_mul(&z3, &z3, &h, m);

    bn_copy(&r->x, &x3);
    bn_copy(&r->y, &y3);
    bn_copy(&r->z, &z3);
    return CryptoOK;
}

int ecc_point_double(EccPoint *r, const EccPoint *p, const EccCurve *curve)
{
    EccPoint pm, rm;
    int rc;

    point_to_mont(&pm, p, curve);
    rc = jac_dbl_mont(&rm, &pm, curve);
    if (rc != CryptoOK)
        return rc;
    point_from_mont(r, &rm, curve);
    return CryptoOK;
}

int ecc_point_add(EccPoint *r, const EccPoint *p, const EccPoint *q,
                  const EccCurve *curve)
{
    EccPoint pm, qm, rm;
    int rc;

    point_to_mont(&pm, p, curve);
    point_to_mont(&qm, q, curve);
    rc = jac_add_mont(&rm, &pm, &qm, curve);
    if (rc != CryptoOK)
        return rc;
    point_from_mont(r, &rm, curve);
    return CryptoOK;
}

int ecc_point_mul(EccPoint *r, const Bn *k, const EccPoint *p,
                  const EccCurve *curve)
{
    /* 5-bit 窗口：预计算 1P..31P */
    enum { WIN = 5, TAB = 1 << WIN };
    EccPoint base_aff, base_m, acc, tmp, tab[TAB];
    Bn kx, ky;
    int bits;
    int i;
    int t;

    if (bn_is_zero(k) || ecc_point_is_infinity(p)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }

    /* 底数规范到仿射普通域，再进 Montgomery Jacobian */
    if (bn_is_one(&p->z)) {
        bn_copy(&base_aff.x, &p->x);
        bn_copy(&base_aff.y, &p->y);
        bn_set_u32(&base_aff.z, 1);
    } else {
        if (ecc_point_to_affine(&kx, &ky, p, curve) != CryptoOK)
            return CryptoErrInternal;
        bn_copy(&base_aff.x, &kx);
        bn_copy(&base_aff.y, &ky);
        bn_set_u32(&base_aff.z, 1);
    }

    point_to_mont(&base_m, &base_aff, curve);
    jac_set_inf(&tab[0]);
    tab[1] = base_m;
    for (t = 2; t < TAB; t++) {
        if (jac_add_mont(&tab[t], &tab[t - 1], &base_m, curve) != CryptoOK)
            return CryptoErrInternal;
    }

    jac_set_inf(&acc);
    bits = bn_bitlen(k);
    i = bits - 1;
    while (i >= 0) {
        if (!bn_get_bit(k, i)) {
            if (jac_dbl_mont(&tmp, &acc, curve) != CryptoOK)
                return CryptoErrInternal;
            acc = tmp;
            i--;
            continue;
        }
        {
            int l = i - WIN + 1;
            int val;
            int s;

            if (l < 0)
                l = 0;
            while (l < i && !bn_get_bit(k, l))
                l++;
            val = 0;
            for (s = i; s >= l; s--) {
                if (jac_dbl_mont(&tmp, &acc, curve) != CryptoOK)
                    return CryptoErrInternal;
                acc = tmp;
                val = (val << 1) | bn_get_bit(k, s);
            }
            if (val > 0 && val < TAB) {
                if (jac_add_mont(&tmp, &acc, &tab[val], curve) != CryptoOK)
                    return CryptoErrInternal;
                acc = tmp;
            }
            i = l - 1;
        }
    }

    point_from_mont(r, &acc, curve);
    cl_secure_zero(&base_aff, sizeof(base_aff));
    cl_secure_zero(&base_m, sizeof(base_m));
    cl_secure_zero(&acc, sizeof(acc));
    cl_secure_zero(&tmp, sizeof(tmp));
    cl_secure_zero(tab, sizeof(tab));
    return CryptoOK;
}

int ecc_build_g_window(EccCurve *c)
{
    EccPoint g_aff, g_m;
    int t;

    if (c == NULL)
        return -1;
    if (c->g_win_ready)
        return 0;

    bn_copy(&g_aff.x, &c->gx);
    bn_copy(&g_aff.y, &c->gy);
    bn_set_u32(&g_aff.z, 1);
    point_to_mont(&g_m, &g_aff, c);

    jac_set_inf(&c->g_win[0]);
    c->g_win[1] = g_m;
    for (t = 2; t < 32; t++) {
        if (jac_add_mont(&c->g_win[t], &c->g_win[t - 1], &g_m, c) != CryptoOK)
            return -1;
    }
    c->g_win_ready = 1;
    return 0;
}

static int scalar_mul_with_tab(EccPoint *r_m, const Bn *k, const EccPoint *tab,
                               const EccCurve *curve)
{
    enum { WIN = 5, TAB = 1 << WIN };
    EccPoint acc, tmp;
    int bits;
    int i;

    jac_set_inf(&acc);
    bits = bn_bitlen(k);
    i = bits - 1;
    while (i >= 0) {
        if (!bn_get_bit(k, i)) {
            if (jac_dbl_mont(&tmp, &acc, curve) != CryptoOK)
                return CryptoErrInternal;
            acc = tmp;
            i--;
            continue;
        }
        {
            int l = i - WIN + 1;
            int val;
            int s;

            if (l < 0)
                l = 0;
            while (l < i && !bn_get_bit(k, l))
                l++;
            val = 0;
            for (s = i; s >= l; s--) {
                if (jac_dbl_mont(&tmp, &acc, curve) != CryptoOK)
                    return CryptoErrInternal;
                acc = tmp;
                val = (val << 1) | bn_get_bit(k, s);
            }
            if (val > 0 && val < TAB) {
                if (jac_add_mont(&tmp, &acc, &tab[val], curve) != CryptoOK)
                    return CryptoErrInternal;
                acc = tmp;
            }
            i = l - 1;
        }
    }
    *r_m = acc;
    return CryptoOK;
}

int ecc_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve)
{
    EccPoint acc_m;
    int rc;

    if (bn_is_zero(k)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }
    if (!curve->g_win_ready)
        return CryptoErrInternal;

    rc = scalar_mul_with_tab(&acc_m, k, curve->g_win, curve);
    if (rc != CryptoOK)
        return rc;
    point_from_mont(r, &acc_m, curve);
    return CryptoOK;
}

int ecc_point_mul2(EccPoint *r, const Bn *k1, const EccPoint *p1,
                   const Bn *k2, const EccPoint *p2, const EccCurve *curve)
{
    EccPoint t[4];
    EccPoint a1, a2, acc, tmp;
    Bn x, y;
    int bits;
    int i;

    if ((bn_is_zero(k1) || ecc_point_is_infinity(p1)) &&
        (bn_is_zero(k2) || ecc_point_is_infinity(p2))) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }

    /* T[1]=P1, T[2]=P2, T[3]=P1+P2（Montgomery） */
    jac_set_inf(&t[0]);
    if (bn_is_one(&p1->z)) {
        point_to_mont(&t[1], p1, curve);
    } else if (ecc_point_is_infinity(p1)) {
        jac_set_inf(&t[1]);
    } else {
        if (ecc_point_to_affine(&x, &y, p1, curve) != CryptoOK)
            return CryptoErrInternal;
        bn_copy(&a1.x, &x);
        bn_copy(&a1.y, &y);
        bn_set_u32(&a1.z, 1);
        point_to_mont(&t[1], &a1, curve);
    }
    if (bn_is_one(&p2->z)) {
        point_to_mont(&t[2], p2, curve);
    } else if (ecc_point_is_infinity(p2)) {
        jac_set_inf(&t[2]);
    } else {
        if (ecc_point_to_affine(&x, &y, p2, curve) != CryptoOK)
            return CryptoErrInternal;
        bn_copy(&a2.x, &x);
        bn_copy(&a2.y, &y);
        bn_set_u32(&a2.z, 1);
        point_to_mont(&t[2], &a2, curve);
    }
    if (jac_add_mont(&t[3], &t[1], &t[2], curve) != CryptoOK)
        return CryptoErrInternal;

    bits = bn_bitlen(k1);
    i = bn_bitlen(k2);
    if (i > bits)
        bits = i;

    jac_set_inf(&acc);
    for (i = bits - 1; i >= 0; i--) {
        int idx;

        if (jac_dbl_mont(&tmp, &acc, curve) != CryptoOK)
            return CryptoErrInternal;
        acc = tmp;
        /* idx: bit1=k1, bit0=k2 → 表为 T[1]=P1,T[2]=P2,T[3]=P1+P2 */
        idx = (bn_get_bit(k1, i) << 1) | bn_get_bit(k2, i);
        if (idx != 0) {
            static const int map[4] = {0, 2, 1, 3};

            if (jac_add_mont(&tmp, &acc, &t[map[idx]], curve) != CryptoOK)
                return CryptoErrInternal;
            acc = tmp;
        }
    }

    point_from_mont(r, &acc, curve);
    cl_secure_zero(t, sizeof(t));
    cl_secure_zero(&acc, sizeof(acc));
    return CryptoOK;
}
