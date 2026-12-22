#include "ecc/ecc.h"
#include "ecc/fe256.h"
#include "ecc/fe384.h"
#include "ecc/fe521.h"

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
    int fast = fe256_on_curve(x, y, curve);

    if (fast >= 0)
        return fast;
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
    if (fe256_curve_ok(curve) && curve->a_is_minus3)
        return fe256_point_mul(r, k, p, curve);
    if (fe384_curve_ok(curve) && curve->a_is_minus3)
        return fe384_point_mul(r, k, p, curve);
    if (fe521_curve_ok(curve) && curve->a_is_minus3)
        return fe521_point_mul(r, k, p, curve);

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
    if (fe256_curve_ok(c) && c->a_is_minus3) {
        if (fe256_build_g_window(c) != 0)
            return -1;
        c->g_win_ready = 1;
        return 0;
    }
    if (fe384_curve_ok(c) && c->a_is_minus3) {
        if (fe384_build_g_window(c) != 0)
            return -1;
        c->g_win_ready = 1;
        return 0;
    }
    if (fe521_curve_ok(c) && c->a_is_minus3) {
        if (fe521_build_g_window(c) != 0)
            return -1;
        c->g_win_ready = 1;
        return 0;
    }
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

    if (fe256_curve_ok(curve) && curve->a_is_minus3)
        return fe256_point_mul_g(r, k, curve);
    if (fe384_curve_ok(curve) && curve->a_is_minus3)
        return fe384_point_mul_g(r, k, curve);
    if (fe521_curve_ok(curve) && curve->a_is_minus3)
        return fe521_point_mul_g(r, k, curve);

    if (bn_is_zero(k)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }
    if (!curve->g_win_ready && ecc_build_g_window((EccCurve *)curve) != 0)
        return CryptoErrInternal;

    rc = scalar_mul_with_tab(&acc_m, k, curve->g_win, curve);
    if (rc != CryptoOK)
        return rc;
    point_from_mont(r, &acc_m, curve);
    return CryptoOK;
}

static int point_to_mont_aff(EccPoint *out_m, const EccPoint *p,
                             const EccCurve *curve)
{
    EccPoint aff;
    Bn x, y;

    if (ecc_point_is_infinity(p)) {
        jac_set_inf(out_m);
        return CryptoOK;
    }
    if (bn_is_one(&p->z)) {
        point_to_mont(out_m, p, curve);
        return CryptoOK;
    }
    if (ecc_point_to_affine(&x, &y, p, curve) != CryptoOK)
        return CryptoErrInternal;
    bn_copy(&aff.x, &x);
    bn_copy(&aff.y, &y);
    bn_set_u32(&aff.z, 1);
    point_to_mont(out_m, &aff, curve);
    return CryptoOK;
}

int ecc_point_mul2(EccPoint *r, const Bn *k1, const EccPoint *p1,
                   const Bn *k2, const EccPoint *p2, const EccCurve *curve)
{
    if (fe256_curve_ok(curve) && curve->a_is_minus3)
        return fe256_point_mul2(r, k1, p1, k2, p2, curve);
    if (fe384_curve_ok(curve) && curve->a_is_minus3)
        return fe384_point_mul2(r, k1, p1, k2, p2, curve);
    if (fe521_curve_ok(curve) && curve->a_is_minus3)
        return fe521_point_mul2(r, k1, p1, k2, p2, curve);

    /*
     * 联合 2-bit 窗口 Shamir：表 tab[i*4+j] = i*P1 + j*P2（i,j=0..3）。
     * 每窗 2 次倍点 + 至多 1 次加点，比逐位交织更少加点。
     */
    enum { WIN = 2, N = 1 << WIN, TAB = N * N };
    EccPoint tab[TAB];
    EccPoint base1, base2, p1x2, p2x2, acc, tmp;
    int bits;
    int i;
    int a, b;

    if ((bn_is_zero(k1) || ecc_point_is_infinity(p1)) &&
        (bn_is_zero(k2) || ecc_point_is_infinity(p2))) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }

    if (point_to_mont_aff(&base1, p1, curve) != CryptoOK ||
        point_to_mont_aff(&base2, p2, curve) != CryptoOK)
        return CryptoErrInternal;

    jac_set_inf(&tab[0]);
    tab[1 * N + 0] = base1; /* 1*P1 */
    tab[0 * N + 1] = base2; /* 1*P2 */
    if (jac_dbl_mont(&p1x2, &base1, curve) != CryptoOK ||
        jac_dbl_mont(&p2x2, &base2, curve) != CryptoOK)
        return CryptoErrInternal;
    tab[2 * N + 0] = p1x2;
    tab[0 * N + 2] = p2x2;
    if (jac_add_mont(&tab[3 * N + 0], &p1x2, &base1, curve) != CryptoOK ||
        jac_add_mont(&tab[0 * N + 3], &p2x2, &base2, curve) != CryptoOK)
        return CryptoErrInternal;

    for (a = 1; a < N; a++) {
        for (b = 1; b < N; b++) {
            if (jac_add_mont(&tab[a * N + b], &tab[a * N + 0], &tab[0 * N + b],
                             curve) != CryptoOK)
                return CryptoErrInternal;
        }
    }

    bits = bn_bitlen(k1);
    i = bn_bitlen(k2);
    if (i > bits)
        bits = i;
    bits = ((bits + WIN - 1) / WIN) * WIN;

    jac_set_inf(&acc);
    for (i = bits - WIN; i >= 0; i -= WIN) {
        int w1 = (bn_get_bit(k1, i + 1) << 1) | bn_get_bit(k1, i);
        int w2 = (bn_get_bit(k2, i + 1) << 1) | bn_get_bit(k2, i);
        int idx = w1 * N + w2;
        int s;

        for (s = 0; s < WIN; s++) {
            if (jac_dbl_mont(&tmp, &acc, curve) != CryptoOK)
                return CryptoErrInternal;
            acc = tmp;
        }
        if (idx != 0) {
            if (jac_add_mont(&tmp, &acc, &tab[idx], curve) != CryptoOK)
                return CryptoErrInternal;
            acc = tmp;
        }
    }

    point_from_mont(r, &acc, curve);
    cl_secure_zero(tab, sizeof(tab));
    cl_secure_zero(&acc, sizeof(acc));
    return CryptoOK;
}
