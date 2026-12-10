/*
 * 256-bit ECC 紧凑域/点运算（P-256 / SM2）：
 *   - 域元素 uint64[4]，Montgomery 乘走 cl_mont_mul256_u64（ADX）
 *   - Jacobian 点约 96 字节，标量乘用指针交换，避免 Bn(~644B) 反复拷贝
 *   - 固定基 G：5 齿 comb；可变基：奇数窗 + 表批仿射；验签：G-comb∥Q-窗
 */
#include "ecc/fe256.h"

#include "bignum/mont_adx.h"
#include "common/mem.h"

#include <string.h>

typedef struct {
    uint64_t v[4];
} Fe;

typedef struct {
    Fe x, y, z;
} Jac;

typedef struct {
    uint64_t mod[4];
    uint64_t rr[4];
    uint64_t one[4];
    uint64_t n0;
    int a_is_minus3;
} FeCtx;

enum { COMB_TEETH = 6, COMB_SPAN = 43, COMB_TAB = 1 << COMB_TEETH }; /* 64，ceil(256/6)=43 */
enum { VWIN = 5, VODD = 1 << (VWIN - 1) }; /* 奇数窗：1P,3P,..31P → 16；表批仿射 */
enum { JWIN = 3, JN = 1 << JWIN };         /* 联合窗 8×8 */

static Jac g_p256_comb[COMB_TAB];
static Jac g_sm2_comb[COMB_TAB];
static int g_p256_ready;
static int g_sm2_ready;

int fe256_curve_ok(const EccCurve *curve)
{
    return curve != NULL && curve->field_len == 32 &&
           curve->field_mont.n == 8;
}

static void fe_from_bn(Fe *r, const Bn *a)
{
    int i;

    memset(r, 0, sizeof(*r));
    for (i = 0; i < 4; i++) {
        uint32_t lo = (2 * i < a->n) ? a->limb[2 * i] : 0;
        uint32_t hi = (2 * i + 1 < a->n) ? a->limb[2 * i + 1] : 0;
        r->v[i] = (uint64_t)lo | ((uint64_t)hi << 32);
    }
}

static void fe_to_bn(Bn *r, const Fe *a)
{
    int i;

    bn_init(r);
    for (i = 0; i < 4; i++) {
        r->limb[2 * i] = (uint32_t)a->v[i];
        r->limb[2 * i + 1] = (uint32_t)(a->v[i] >> 32);
    }
    r->n = 8;
    while (r->n > 0 && r->limb[r->n - 1] == 0)
        r->n--;
}

static void ctx_from_curve(FeCtx *c, const EccCurve *curve)
{
    fe_from_bn((Fe *)c->mod, &curve->field_mont.mod);
    fe_from_bn((Fe *)c->rr, &curve->field_mont.rr);
    fe_from_bn((Fe *)c->one, &curve->field_mont.one);
    c->n0 = curve->field_mont.n0inv64;
    if (c->n0 == 0)
        c->n0 = cl_mont_n0_u64(c->mod[0]);
    c->a_is_minus3 = curve->a_is_minus3;
}

static void fe_mul(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
    cl_mont_mul256_u64(r->v, a->v, b->v, c->mod, c->n0);
}

static void fe_sqr(Fe *r, const Fe *a, const FeCtx *c)
{
    cl_mont_sqr256_u64(r->v, a->v, c->mod, c->n0);
}

static int fe_is_zero(const Fe *a)
{
    return (a->v[0] | a->v[1] | a->v[2] | a->v[3]) == 0;
}

static int fe_eq(const Fe *a, const uint64_t b[4])
{
    return a->v[0] == b[0] && a->v[1] == b[1] && a->v[2] == b[2] &&
           a->v[3] == b[3];
}

static int jac_is_affine(const Jac *p, const FeCtx *c)
{
    return fe_eq(&p->z, c->one);
}

static void fe_add(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
    uint64_t t[5];
    unsigned __int128 s;
    uint64_t borrow;
    int i;
    int ge;

    s = 0;
    for (i = 0; i < 4; i++) {
        s += (unsigned __int128)a->v[i] + b->v[i];
        t[i] = (uint64_t)s;
        s >>= 64;
    }
    t[4] = (uint64_t)s;

    ge = (t[4] != 0);
    if (!ge) {
        for (i = 3; i >= 0; i--) {
            if (t[i] != c->mod[i]) {
                ge = t[i] > c->mod[i];
                break;
            }
        }
        if (i < 0)
            ge = 1;
    }
    if (!ge) {
        for (i = 0; i < 4; i++)
            r->v[i] = t[i];
        return;
    }
    borrow = 0;
    for (i = 0; i < 4; i++) {
        unsigned __int128 v =
            (unsigned __int128)t[i] - c->mod[i] - borrow;
        r->v[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }
}

static void fe_sub(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
    uint64_t diff[4];
    uint64_t borrow = 0;
    int i;
    int neg = 0;

    for (i = 0; i < 4; i++) {
        unsigned __int128 v =
            (unsigned __int128)a->v[i] - b->v[i] - borrow;
        diff[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }
    if (borrow) {
        unsigned __int128 s = 0;
        neg = 1;
        for (i = 0; i < 4; i++) {
            s += (unsigned __int128)diff[i] + c->mod[i];
            r->v[i] = (uint64_t)s;
            s >>= 64;
        }
        (void)neg;
        return;
    }
    for (i = 0; i < 4; i++)
        r->v[i] = diff[i];
}

static void fe_to_mont(Fe *r, const Fe *a, const FeCtx *c)
{
    fe_mul(r, a, (const Fe *)c->rr, c);
}

static void fe_from_mont(Fe *r, const Fe *a, const FeCtx *c)
{
    Fe one;

    memset(&one, 0, sizeof(one));
    one.v[0] = 1;
    fe_mul(r, a, &one, c);
}

static void jac_inf(Jac *p)
{
    memset(p, 0, sizeof(*p));
}

static int jac_is_inf(const Jac *p)
{
    return fe_is_zero(&p->z);
}

static void jac_dbl(Jac *r, const Jac *p, const FeCtx *c)
{
    Fe xx, yy, yyyy, zz, s, t, u, m, x3, y3, z3;

    if (jac_is_inf(p) || fe_is_zero(&p->y)) {
        jac_inf(r);
        return;
    }

    fe_sqr(&xx, &p->x, c);
    fe_sqr(&yy, &p->y, c);
    fe_sqr(&yyyy, &yy, c);
    fe_sqr(&zz, &p->z, c);

    fe_add(&t, &p->x, &yy, c);
    fe_sqr(&t, &t, c);
    fe_sub(&t, &t, &xx, c);
    fe_sub(&t, &t, &yyyy, c);
    fe_add(&s, &t, &t, c);

    if (c->a_is_minus3) {
        fe_add(&t, &p->x, &zz, c);
        fe_sub(&u, &p->x, &zz, c);
        fe_mul(&m, &t, &u, c);
        fe_add(&t, &m, &m, c);
        fe_add(&m, &t, &m, c);
    } else {
        /* 本路径仅服务 a≡-3 曲线；保留占位避免误用 */
        fe_add(&m, &xx, &xx, c);
        fe_add(&m, &m, &xx, c);
    }

    fe_sqr(&x3, &m, c);
    fe_sub(&x3, &x3, &s, c);
    fe_sub(&x3, &x3, &s, c);

    fe_sub(&t, &s, &x3, c);
    fe_mul(&y3, &m, &t, c);
    fe_add(&t, &yyyy, &yyyy, c);
    fe_add(&t, &t, &t, c);
    fe_add(&t, &t, &t, c);
    fe_sub(&y3, &y3, &t, c);

    fe_mul(&z3, &p->y, &p->z, c);
    fe_add(&z3, &z3, &z3, c);

    r->x = x3;
    r->y = y3;
    r->z = z3;
}

static void jac_add(Jac *r, const Jac *p, const Jac *q, const FeCtx *c)
{
    Fe z1z1, z2z2, u1, u2, s1, s2, h, hh, hhh, rc, v, t, x3, y3, z3;

    if (jac_is_inf(p)) {
        *r = *q;
        return;
    }
    if (jac_is_inf(q)) {
        *r = *p;
        return;
    }

    fe_sqr(&z1z1, &p->z, c);
    fe_sqr(&z2z2, &q->z, c);
    fe_mul(&u1, &p->x, &z2z2, c);
    fe_mul(&u2, &q->x, &z1z1, c);
    fe_mul(&t, &q->z, &z2z2, c);
    fe_mul(&s1, &p->y, &t, c);
    fe_mul(&t, &p->z, &z1z1, c);
    fe_mul(&s2, &q->y, &t, c);
    fe_sub(&h, &u2, &u1, c);
    fe_sub(&rc, &s2, &s1, c);

    if (fe_is_zero(&h)) {
        if (fe_is_zero(&rc))
            jac_dbl(r, p, c);
        else
            jac_inf(r);
        return;
    }

    fe_sqr(&hh, &h, c);
    fe_mul(&hhh, &h, &hh, c);
    fe_mul(&v, &u1, &hh, c);

    fe_sqr(&x3, &rc, c);
    fe_sub(&x3, &x3, &hhh, c);
    fe_sub(&x3, &x3, &v, c);
    fe_sub(&x3, &x3, &v, c);

    fe_sub(&t, &v, &x3, c);
    fe_mul(&y3, &rc, &t, c);
    fe_mul(&t, &s1, &hhh, c);
    fe_sub(&y3, &y3, &t, c);

    fe_mul(&z3, &p->z, &q->z, c);
    fe_mul(&z3, &z3, &h, c);

    r->x = x3;
    r->y = y3;
    r->z = z3;
}

/* Q 为仿射（Z = R = Mont(1)）时的混合加点 */
static void jac_add_mixed(Jac *r, const Jac *p, const Jac *q, const FeCtx *c)
{
    Fe z1z1, u2, s2, h, hh, hhh, rc, v, t, x3, y3, z3;

    if (jac_is_inf(p)) {
        *r = *q;
        return;
    }
    if (jac_is_inf(q)) {
        *r = *p;
        return;
    }

    fe_sqr(&z1z1, &p->z, c);
    fe_mul(&u2, &q->x, &z1z1, c);
    fe_mul(&t, &p->z, &z1z1, c);
    fe_mul(&s2, &q->y, &t, c);
    fe_sub(&h, &u2, &p->x, c);
    fe_sub(&rc, &s2, &p->y, c);

    if (fe_is_zero(&h)) {
        if (fe_is_zero(&rc))
            jac_dbl(r, p, c);
        else
            jac_inf(r);
        return;
    }

    fe_sqr(&hh, &h, c);
    fe_mul(&hhh, &h, &hh, c);
    fe_mul(&v, &p->x, &hh, c);

    fe_sqr(&x3, &rc, c);
    fe_sub(&x3, &x3, &hhh, c);
    fe_sub(&x3, &x3, &v, c);
    fe_sub(&x3, &x3, &v, c);

    fe_sub(&t, &v, &x3, c);
    fe_mul(&y3, &rc, &t, c);
    fe_mul(&t, &p->y, &hhh, c);
    fe_sub(&y3, &y3, &t, c);

    fe_mul(&z3, &p->z, &h, c);

    r->x = x3;
    r->y = y3;
    r->z = z3;
}

/* r = a^{p-2}；用 5-bit 窗口缩短乘法次数（相对逐位） */
static void fe_inv(Fe *r, const Fe *a, const FeCtx *c)
{
    enum { WIN = 5, TAB = 1 << WIN };
    Fe pm2, acc, tab[TAB];
    uint64_t borrow = 2;
    int i, bit, started = 0;

    for (i = 0; i < 4; i++) {
        unsigned __int128 v = (unsigned __int128)c->mod[i] - borrow;
        pm2.v[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }

    tab[0] = *(const Fe *)c->one;
    tab[1] = *a;
    for (i = 2; i < TAB; i++)
        fe_mul(&tab[i], &tab[i - 1], a, c);

    acc = *(const Fe *)c->one;
    for (bit = 255; bit >= 0;) {
        if (((pm2.v[bit / 64] >> (bit % 64)) & 1ull) == 0) {
            if (started)
                fe_sqr(&acc, &acc, c);
            bit--;
            continue;
        }
        {
            int l = bit - WIN + 1;
            int val = 0;
            int s;

            if (l < 0)
                l = 0;
            while (l < bit &&
                   (((pm2.v[l / 64] >> (l % 64)) & 1ull) == 0))
                l++;
            for (s = bit; s >= l; s--) {
                if (started)
                    fe_sqr(&acc, &acc, c);
                val = (val << 1) |
                      (int)((pm2.v[s / 64] >> (s % 64)) & 1ull);
                started = 1;
            }
            if (val > 0)
                fe_mul(&acc, &acc, &tab[val], c);
            bit = l - 1;
        }
    }
    *r = acc;
}

static int jac_to_affine_x_bn(Bn *x, const Jac *p, const FeCtx *c)
{
    Fe zinv, z2, xr, xn;

    if (jac_is_inf(p))
        return -1;
    fe_inv(&zinv, &p->z, c);
    fe_sqr(&z2, &zinv, c);
    fe_mul(&xr, &p->x, &z2, c);
    fe_from_mont(&xn, &xr, c);
    fe_to_bn(x, &xn);
    return 0;
}

static int jac_to_affine_bn(Bn *x, Bn *y, const Jac *p, const FeCtx *c)
{
    Fe zinv, z2, z3, xr, yr, xn, yn;

    if (jac_is_inf(p))
        return -1;

    fe_inv(&zinv, &p->z, c);
    fe_sqr(&z2, &zinv, c);
    fe_mul(&z3, &z2, &zinv, c);
    fe_mul(&xr, &p->x, &z2, c);
    fe_mul(&yr, &p->y, &z3, c);
    fe_from_mont(&xn, &xr, c);
    fe_from_mont(&yn, &yr, c);
    fe_to_bn(x, &xn);
    fe_to_bn(y, &yn);
    return 0;
}

static int load_affine_mont(Jac *out, const EccPoint *p, const EccCurve *curve,
                            const FeCtx *c)
{
    Fe x, y, z;
    Bn ax, ay;

    if (ecc_point_is_infinity(p)) {
        jac_inf(out);
        return 0;
    }
    if (bn_is_one(&p->z)) {
        fe_from_bn(&x, &p->x);
        fe_from_bn(&y, &p->y);
    } else {
        if (ecc_point_to_affine(&ax, &ay, p, curve) != CryptoOK)
            return -1;
        fe_from_bn(&x, &ax);
        fe_from_bn(&y, &ay);
    }
    fe_to_mont(&out->x, &x, c);
    fe_to_mont(&out->y, &y, c);
    memset(&z, 0, sizeof(z));
    z.v[0] = 1;
    fe_to_mont(&out->z, &z, c);
    return 0;
}

/* 表项仿射化（Montgomery 批量求逆，一次 fe_inv） */
static void batch_affine(Jac *tab, int n, const FeCtx *c)
{
    Fe acc[64];
    Fe inv, zinv, z2, z3, xr, yr;
    int idx[64];
    int m = 0;
    int i;

    for (i = 0; i < n && m < 64; i++) {
        if (jac_is_inf(&tab[i]))
            continue;
        idx[m] = i;
        if (m == 0)
            acc[0] = tab[i].z;
        else
            fe_mul(&acc[m], &acc[m - 1], &tab[i].z, c);
        m++;
    }
    if (m == 0)
        return;

    fe_inv(&inv, &acc[m - 1], c);
    for (i = m - 1; i >= 0; i--) {
        Jac *p = &tab[idx[i]];

        if (i == 0)
            zinv = inv;
        else {
            fe_mul(&zinv, &inv, &acc[i - 1], c);
            fe_mul(&inv, &inv, &p->z, c);
        }
        fe_sqr(&z2, &zinv, c);
        fe_mul(&z3, &z2, &zinv, c);
        fe_mul(&xr, &p->x, &z2, c);
        fe_mul(&yr, &p->y, &z3, c);
        p->x = xr;
        p->y = yr;
        p->z = *(const Fe *)c->one;
    }
}

/* 奇数滑动窗口：tab[i] = (2i+1)*P */
static int scalar_mul_odd(Jac *out, const Bn *k, const Jac *tab, int win,
                          const FeCtx *c)
{
    const int odd_n = 1 << (win - 1);
    Jac acc, tmp, *cur, *nxt, *swp;
    int bits;
    int i;
    int started = 0;

    jac_inf(&acc);
    cur = &acc;
    nxt = &tmp;
    bits = bn_bitlen(k);
    i = bits - 1;
    while (i >= 0) {
        if (!bn_get_bit(k, i)) {
            if (started) {
                jac_dbl(nxt, cur, c);
                swp = cur;
                cur = nxt;
                nxt = swp;
            }
            i--;
            continue;
        }
        {
            int l = i - win + 1;
            int val;
            int s;

            if (l < 0)
                l = 0;
            while (l < i && !bn_get_bit(k, l))
                l++;
            val = 0;
            for (s = i; s >= l; s--) {
                if (started) {
                    jac_dbl(nxt, cur, c);
                    swp = cur;
                    cur = nxt;
                    nxt = swp;
                }
                val = (val << 1) | bn_get_bit(k, s);
            }
            /* val 为奇数 */
            if (val > 0 && (val >> 1) < odd_n) {
                if (!started) {
                    *cur = tab[val >> 1];
                    started = 1;
                } else if (jac_is_affine(&tab[val >> 1], c)) {
                    jac_add_mixed(nxt, cur, &tab[val >> 1], c);
                    swp = cur;
                    cur = nxt;
                    nxt = swp;
                } else {
                    jac_add(nxt, cur, &tab[val >> 1], c);
                    swp = cur;
                    cur = nxt;
                    nxt = swp;
                }
            }
            i = l - 1;
        }
    }
    if (!started)
        jac_inf(cur);
    *out = *cur;
    return 0;
}

static Jac *g_comb_for(const EccCurve *curve)
{
    if (curve->algorithm == AsymmetricECC256)
        return g_p256_comb;
    if (curve->algorithm == AsymmetricSM2)
        return g_sm2_comb;
    return NULL;
}

static int *g_ready_for(const EccCurve *curve)
{
    if (curve->algorithm == AsymmetricECC256)
        return &g_p256_ready;
    if (curve->algorithm == AsymmetricSM2)
        return &g_sm2_ready;
    return NULL;
}

/* 预计算 comb：T[i] = (i0 + i1·2^64 + i2·2^128 + i3·2^192)·G */
int fe256_build_g_window(const EccCurve *curve)
{
    FeCtx ctx;
    Jac *tab;
    int *ready;
    Jac g, gpow[COMB_TEETH], tmp;
    int i, t, b;

    if (!fe256_curve_ok(curve) || !curve->a_is_minus3)
        return -1;
    tab = g_comb_for(curve);
    ready = g_ready_for(curve);
    if (tab == NULL || ready == NULL)
        return -1;
    if (*ready)
        return 0;

    ctx_from_curve(&ctx, curve);
    {
        EccPoint g_aff;
        bn_copy(&g_aff.x, &curve->gx);
        bn_copy(&g_aff.y, &curve->gy);
        bn_set_u32(&g_aff.z, 1);
        if (load_affine_mont(&g, &g_aff, curve, &ctx) != 0)
            return -1;
    }

    gpow[0] = g;
    for (t = 1; t < COMB_TEETH; t++) {
        gpow[t] = gpow[t - 1];
        for (b = 0; b < COMB_SPAN; b++) {
            jac_dbl(&tmp, &gpow[t], &ctx);
            gpow[t] = tmp;
        }
    }

    jac_inf(&tab[0]);
    for (i = 1; i < COMB_TAB; i++) {
        jac_inf(&tab[i]);
        for (t = 0; t < COMB_TEETH; t++) {
            if ((i >> t) & 1) {
                jac_add(&tmp, &tab[i], &gpow[t], &ctx);
                tab[i] = tmp;
            }
        }
    }
    batch_affine(tab, COMB_TAB, &ctx);
    *ready = 1;
    return 0;
}

static int comb_digit(const Bn *k, int j)
{
    int i;
    int idx = 0;

    for (i = 0; i < COMB_TEETH; i++)
        idx |= bn_get_bit(k, j + i * COMB_SPAN) << i;
    return idx;
}

static int scalar_mul_g_comb(Jac *out, const Bn *k, const Jac *tab,
                             const FeCtx *c)
{
    Jac acc, tmp, *cur, *nxt, *swp;
    int j;
    int started = 0;

    jac_inf(&acc);
    cur = &acc;
    nxt = &tmp;
    for (j = COMB_SPAN - 1; j >= 0; j--) {
        int idx = comb_digit(k, j);

        if (!started) {
            if (idx == 0)
                continue;
            *cur = tab[idx];
            started = 1;
            continue;
        }
        jac_dbl(nxt, cur, c);
        swp = cur;
        cur = nxt;
        nxt = swp;
        if (idx != 0) {
            jac_add_mixed(nxt, cur, &tab[idx], c);
            swp = cur;
            cur = nxt;
            nxt = swp;
        }
    }
    if (!started)
        jac_inf(cur);
    *out = *cur;
    return 0;
}

int fe256_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve)
{
    FeCtx ctx;
    Jac *tab;
    Jac acc;
    Bn x, y;

    if (!fe256_curve_ok(curve))
        return CryptoErrInternal;
    if (bn_is_zero(k)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }
    if (fe256_build_g_window(curve) != 0)
        return CryptoErrInternal;
    tab = g_comb_for(curve);
    ctx_from_curve(&ctx, curve);
    if (scalar_mul_g_comb(&acc, k, tab, &ctx) != 0)
        return CryptoErrInternal;
    if (jac_to_affine_bn(&x, &y, &acc, &ctx) != 0)
        return CryptoErrInternal;
    bn_copy(&r->x, &x);
    bn_copy(&r->y, &y);
    bn_set_u32(&r->z, 1);
    return CryptoOK;
}

static int fe256_point_mul_jac(Jac *acc, const Bn *k, const EccPoint *p,
                               const EccCurve *curve, FeCtx *ctx)
{
    Jac base, twop, tab[VODD];
    int t;

    if (load_affine_mont(&base, p, curve, ctx) != 0)
        return CryptoErrInternal;
    tab[0] = base;
    jac_dbl(&twop, &base, ctx);
    for (t = 1; t < VODD; t++)
        jac_add(&tab[t], &tab[t - 1], &twop, ctx);
    batch_affine(tab, VODD, ctx);
    if (scalar_mul_odd(acc, k, tab, VWIN, ctx) != 0)
        return CryptoErrInternal;
    cl_secure_zero(tab, sizeof(tab));
    return CryptoOK;
}

int fe256_point_mul(EccPoint *r, const Bn *k, const EccPoint *p,
                    const EccCurve *curve)
{
    FeCtx ctx;
    Jac acc;
    Bn x, y;

    if (!fe256_curve_ok(curve))
        return CryptoErrInternal;
    if (bn_is_zero(k) || ecc_point_is_infinity(p)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }

    ctx_from_curve(&ctx, curve);
    if (fe256_point_mul_jac(&acc, k, p, curve, &ctx) != CryptoOK)
        return CryptoErrInternal;
    if (jac_to_affine_bn(&x, &y, &acc, &ctx) != 0)
        return CryptoErrInternal;
    bn_copy(&r->x, &x);
    bn_copy(&r->y, &y);
    bn_set_u32(&r->z, 1);
    return CryptoOK;
}

int fe256_point_mul_x(Bn *x_out, const Bn *k, const EccPoint *p,
                      const EccCurve *curve)
{
    FeCtx ctx;
    Jac acc;

    if (!fe256_curve_ok(curve) || x_out == NULL)
        return CryptoErrInternal;
    if (bn_is_zero(k) || ecc_point_is_infinity(p))
        return CryptoErrKey;

    ctx_from_curve(&ctx, curve);
    if (fe256_point_mul_jac(&acc, k, p, curve, &ctx) != CryptoOK)
        return CryptoErrInternal;
    if (jac_is_inf(&acc))
        return CryptoErrKey;
    if (jac_to_affine_x_bn(x_out, &acc, &ctx) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}

static int point_is_g(const EccPoint *p, const EccCurve *curve)
{
    return bn_is_one(&p->z) && bn_cmp(&p->x, &curve->gx) == 0 &&
           bn_cmp(&p->y, &curve->gy) == 0;
}

/* 验签热路径：u1·G 走 comb，u2·Q 走奇数窗，再相加 */
static int fe256_mul2_g_var(EccPoint *r, const Bn *k1, const Bn *k2,
                            const EccPoint *q, const EccCurve *curve)
{
    FeCtx ctx;
    Jac gacc, qacc, sum;
    Jac base, twop, tab[VODD];
    Bn x, y;
    int t;

    if (fe256_build_g_window(curve) != 0)
        return CryptoErrInternal;
    ctx_from_curve(&ctx, curve);

    if (!bn_is_zero(k1)) {
        if (scalar_mul_g_comb(&gacc, k1, g_comb_for(curve), &ctx) != 0)
            return CryptoErrInternal;
    } else {
        jac_inf(&gacc);
    }

    if (bn_is_zero(k2) || ecc_point_is_infinity(q)) {
        jac_inf(&qacc);
    } else {
        if (load_affine_mont(&base, q, curve, &ctx) != 0)
            return CryptoErrInternal;
        tab[0] = base;
        jac_dbl(&twop, &base, &ctx);
        for (t = 1; t < VODD; t++)
            jac_add(&tab[t], &tab[t - 1], &twop, &ctx);
        batch_affine(tab, VODD, &ctx);
        if (scalar_mul_odd(&qacc, k2, tab, VWIN, &ctx) != 0)
            return CryptoErrInternal;
        cl_secure_zero(tab, sizeof(tab));
    }

    if (jac_is_inf(&gacc))
        sum = qacc;
    else if (jac_is_inf(&qacc))
        sum = gacc;
    else
        jac_add(&sum, &gacc, &qacc, &ctx);

    if (jac_to_affine_bn(&x, &y, &sum, &ctx) != 0)
        return CryptoErrInternal;
    bn_copy(&r->x, &x);
    bn_copy(&r->y, &y);
    bn_set_u32(&r->z, 1);
    return CryptoOK;
}

int fe256_point_mul2(EccPoint *r, const Bn *k1, const EccPoint *p1,
                     const Bn *k2, const EccPoint *p2, const EccCurve *curve)
{
    FeCtx ctx;
    Jac tab[JN * JN];
    Jac base1, base2, p1x2, p2x2, acc, tmp;
    Jac *cur, *nxt, *swp;
    Bn x, y;
    int bits, i, a, b;

    if (!fe256_curve_ok(curve))
        return CryptoErrInternal;
    if ((bn_is_zero(k1) || ecc_point_is_infinity(p1)) &&
        (bn_is_zero(k2) || ecc_point_is_infinity(p2))) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }

    if (point_is_g(p1, curve))
        return fe256_mul2_g_var(r, k1, k2, p2, curve);

    ctx_from_curve(&ctx, curve);
    if (load_affine_mont(&base1, p1, curve, &ctx) != 0 ||
        load_affine_mont(&base2, p2, curve, &ctx) != 0)
        return CryptoErrInternal;

    jac_inf(&tab[0]);
    tab[1 * JN + 0] = base1;
    tab[0 * JN + 1] = base2;
    jac_dbl(&p1x2, &base1, &ctx);
    jac_dbl(&p2x2, &base2, &ctx);
    tab[2 * JN + 0] = p1x2;
    tab[0 * JN + 2] = p2x2;
    jac_add(&tab[3 * JN + 0], &p1x2, &base1, &ctx);
    jac_add(&tab[0 * JN + 3], &p2x2, &base2, &ctx);
    /* 4..7 * P1 / P2 */
    for (a = 4; a < JN; a++) {
        jac_add(&tab[a * JN + 0], &tab[(a - 1) * JN + 0], &base1, &ctx);
        jac_add(&tab[0 * JN + a], &tab[0 * JN + (a - 1)], &base2, &ctx);
    }
    for (a = 1; a < JN; a++) {
        for (b = 1; b < JN; b++)
            jac_add(&tab[a * JN + b], &tab[a * JN + 0], &tab[0 * JN + b],
                    &ctx);
    }
    /* 基点 1*P1 / 1*P2 为仿射；其余保持 Jacobian，加点时按 Z 选择 mixed */

    bits = bn_bitlen(k1);
    i = bn_bitlen(k2);
    if (i > bits)
        bits = i;
    bits = ((bits + JWIN - 1) / JWIN) * JWIN;

    jac_inf(&acc);
    cur = &acc;
    nxt = &tmp;
    for (i = bits - JWIN; i >= 0; i -= JWIN) {
        int w1 = 0, w2 = 0, idx, s;

        for (s = JWIN - 1; s >= 0; s--) {
            w1 = (w1 << 1) | bn_get_bit(k1, i + s);
            w2 = (w2 << 1) | bn_get_bit(k2, i + s);
        }
        idx = w1 * JN + w2;
        for (s = 0; s < JWIN; s++) {
            jac_dbl(nxt, cur, &ctx);
            swp = cur;
            cur = nxt;
            nxt = swp;
        }
        if (idx != 0) {
            if (jac_is_affine(&tab[idx], &ctx))
                jac_add_mixed(nxt, cur, &tab[idx], &ctx);
            else
                jac_add(nxt, cur, &tab[idx], &ctx);
            swp = cur;
            cur = nxt;
            nxt = swp;
        }
    }

    if (jac_to_affine_bn(&x, &y, cur, &ctx) != 0)
        return CryptoErrInternal;
    bn_copy(&r->x, &x);
    bn_copy(&r->y, &y);
    bn_set_u32(&r->z, 1);
    cl_secure_zero(tab, sizeof(tab));
    return CryptoOK;
}

static void ctx_from_order(FeCtx *c, const EccCurve *curve)
{
    fe_from_bn((Fe *)c->mod, &curve->order_mont.mod);
    fe_from_bn((Fe *)c->rr, &curve->order_mont.rr);
    fe_from_bn((Fe *)c->one, &curve->order_mont.one);
    c->n0 = curve->order_mont.n0inv64;
    if (c->n0 == 0)
        c->n0 = cl_mont_n0_u64(c->mod[0]);
    c->a_is_minus3 = 0;
}

int fe256_order_inv(Bn *r, const Bn *a, const EccCurve *curve)
{
    FeCtx ctx;
    Fe am, inv, an;

    if (!fe256_curve_ok(curve) || curve->order_mont.n != 8)
        return -1;
    if (bn_is_zero(a))
        return -1;

    ctx_from_order(&ctx, curve);
    fe_from_bn(&an, a);
    fe_to_mont(&am, &an, &ctx);
    fe_inv(&inv, &am, &ctx);
    fe_from_mont(&an, &inv, &ctx);
    fe_to_bn(r, &an);
    return 0;
}

int fe256_reduce_to_order(Bn *r, const Bn *a, const EccCurve *curve)
{
    if (curve == NULL || a == NULL || r == NULL)
        return -1;
    if (bn_cmp(a, &curve->n) < 0) {
        bn_copy(r, a);
        return 0;
    }
    return bn_mod(r, a, &curve->n) == 0 ? 0 : -1;
}
