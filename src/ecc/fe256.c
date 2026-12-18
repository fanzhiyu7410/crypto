/*
 * 256-bit ECC 紧凑域/点运算（P-256 / SM2）：
 *   - P-256：专用 Montgomery（n0=1 幻方约化；aarch64 默认 asm）
 *   - SM2：Solinas 规范域乘；其余曲线：通用 mont_mul256
 *   - Jacobian 点约 96 字节，标量乘用指针交换，避免 Bn(~644B) 反复拷贝
 *   - 固定基 G：P-256 / SM2 均为 8-bit 有符号窗（约 32 次混合加、无倍点），表不共用
 *   - 可变基：奇数窗 + 表批仿射；验签：G 固定基 ∥ Q-comb
 */
#include "ecc/fe256.h"
#include "ecc/fe256_solinas.h"
#include "ecc/fe256_p256_mont.h"
#include "ecc/fe256_nistz.h"

#include "bignum/mont_adx.h"
#include "bignum/mont_inline.h"
#include "common/mem.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define FE_ALWAYS_INLINE static inline __attribute__((always_inline))
#else
#define FE_ALWAYS_INLINE static inline
#endif

typedef struct {
    uint64_t v[4];
} Fe;

typedef struct {
    Fe x, y, z;
} Jac;

typedef struct {
    Fe x, y;
} Affine;

typedef struct {
    uint64_t mod[4];
    uint64_t rr[4];
    uint64_t one[4];
    uint64_t n0;
    int a_is_minus3;
} FeCtx;

enum { VWIN = 5, VODD = 1 << (VWIN - 1) }; /* 奇数窗：1P,3P,..31P → 16；表批仿射 */
enum { JWIN = 3, JN = 1 << JWIN };         /* 联合窗 8×8 */
enum { QCOMB_TEETH = 8, QCOMB_SPAN = 32, QCOMB_TAB = 1 << QCOMB_TEETH };
/* 8-bit 有符号固定基：d·256^i·G，d=1..128。32×128 仿射点 = 256 KiB。
 * P-256 与 SM2 素数、基点不同，各持一张表。 */
enum { W8_LIMBS = 32, W8_DIG = 128 };

#if defined(__GNUC__) || defined(__clang__)
#define FE_ALIGN64 __attribute__((aligned(64)))
#else
#define FE_ALIGN64
#endif

typedef struct {
    Affine tab[QCOMB_TAB];
} FeKeyComb;

/* 所有密钥缓存指针的读取/发布都在该锁内；释放与构建也互斥。 */
static atomic_flag g_key_comb_lock = ATOMIC_FLAG_INIT;

static Affine FE_ALIGN64 g_p256_base[W8_LIMBS][W8_DIG];
static Affine g_p256_carry; /* 2^256·G，有符号进位 */
static Affine FE_ALIGN64 g_sm2_base[W8_LIMBS][W8_DIG];
static Affine g_sm2_carry;
static atomic_int g_p256_ready;
static atomic_int g_sm2_ready;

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

/* P-256 素数（规范/域模数同构，供 Solinas 判定）。阶 n 不会命中。 */
static int fe_is_p256(const FeCtx *c)
{
    return c->mod[0] == 0xFFFFFFFFFFFFFFFFULL &&
           c->mod[1] == 0x00000000FFFFFFFFULL &&
           c->mod[2] == 0 &&
           c->mod[3] == 0xFFFFFFFF00000001ULL;
}

/* sm2p256v1 域素数。阶 n 低位不同，标量求逆仍走通用窗。 */
static int fe_is_sm2(const FeCtx *c)
{
    return c->mod[0] == 0xFFFFFFFFFFFFFFFFULL &&
           c->mod[1] == 0xFFFFFFFF00000000ULL &&
           c->mod[2] == 0xFFFFFFFFFFFFFFFFULL &&
           c->mod[3] == 0xFFFFFFFEFFFFFFFFULL;
}

/*
 * Solinas 规范域仅留给 SM2（素数形态适合带符号折叠）。
 * P-256 改走专用 Montgomery（n0=1 幻方约化），与 OpenSSL nistz256 同族。
 */
static int fe256_solinas_curve(const FeCtx *c)
{
    if (!FE256_SOLINAS)
        return 0;
    return fe_is_sm2(c);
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
    if (fe256_solinas_curve(c)) {
        /* SM2：Fe 直接用规范表示（z=1 即仿射），不走 Montgomery */
        memset(c->one, 0, sizeof(c->one));
        c->one[0] = 1;
    }
}

FE_ALWAYS_INLINE void fe_mul(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
#if defined(__GNUC__) || defined(__clang__)
    if (fe_is_p256(c)) {
        /* 轻量专用 asm；nistz 外层 mul 多一层栈帧，求逆等热路径更慢 */
        fe_p256_mul_mont(r->v, a->v, b->v);
        return;
    }
#endif
#if FE256_SOLINAS
    if (fe_is_sm2(c)) {
        uint64_t z[8];

        fe_sol_mul512(z, a->v, b->v);
        fe_solinas_reduce_sm2(r->v, z, c->mod);
        return;
    }
#endif
    if (cl_mont_mul256_adx_available()) {
        cl_mont_mul256_adx(r->v, a->v, b->v, c->mod, c->n0);
        return;
    }
#if defined(__GNUC__) || defined(__clang__)
    cl_mont_mul4_inline(r->v, a->v, b->v, c->mod, c->n0);
#else
    cl_mont_mul4_c(r->v, a->v, b->v, c->mod, c->n0);
#endif
}

FE_ALWAYS_INLINE void fe_sqr(Fe *r, const Fe *a, const FeCtx *c)
{
#if defined(__GNUC__) || defined(__clang__)
    if (fe_is_p256(c)) {
        fe_p256_sqr_mont(r->v, a->v);
        return;
    }
#endif
#if FE256_SOLINAS
    if (fe_is_sm2(c)) {
        uint64_t z[8];

        fe_solinas_sqr512(z, a->v);
        fe_solinas_reduce_sm2(r->v, z, c->mod);
        return;
    }
#endif
    fe_mul(r, a, a, c);
}

FE_ALWAYS_INLINE int fe_is_zero(const Fe *a)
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

FE_ALWAYS_INLINE void fe_add(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
#if defined(__GNUC__) || defined(__clang__)
    if (fe_is_p256(c)) {
        fe_p256_add(r->v, a->v, b->v);
        return;
    }
#endif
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
}

FE_ALWAYS_INLINE void fe_sub(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
#if defined(__GNUC__) || defined(__clang__)
    if (fe_is_p256(c)) {
        fe_p256_sub(r->v, a->v, b->v);
        return;
    }
#endif
    {
        uint64_t diff[4];
        uint64_t borrow = 0;
        int i;

        for (i = 0; i < 4; i++) {
            unsigned __int128 v =
                (unsigned __int128)a->v[i] - b->v[i] - borrow;
            diff[i] = (uint64_t)v;
            borrow = (uint64_t)(v >> 64) ? 1u : 0u;
        }
        if (borrow) {
            unsigned __int128 s = 0;
            for (i = 0; i < 4; i++) {
                s += (unsigned __int128)diff[i] + c->mod[i];
                r->v[i] = (uint64_t)s;
                s >>= 64;
            }
            return;
        }
        for (i = 0; i < 4; i++)
            r->v[i] = diff[i];
    }
}

FE_ALWAYS_INLINE void fe_neg(Fe *r, const Fe *a, const FeCtx *c)
{
#if defined(__GNUC__) || defined(__clang__)
    if (fe_is_p256(c)) {
        fe_p256_neg(r->v, a->v);
        return;
    }
#endif
    {
        Fe z;

        z.v[0] = z.v[1] = z.v[2] = z.v[3] = 0;
        fe_sub(r, &z, a, c);
    }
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

/* Jac 与 ClNistzPoint 均为 3×4×u64，可直接别名，避免热路径 memcpy。 */
#if FE256_NISTZ
_Static_assert(sizeof(Jac) == sizeof(ClNistzPoint), "Jac/ClNistzPoint layout");
#endif

static void jac_dbl(Jac *r, const Jac *p, const FeCtx *c)
{
    Fe xx, yy, yyyy, zz, s, t, u, m, x3, y3, z3;

#if FE256_NISTZ
    if (fe_is_p256(c)) {
        if (jac_is_inf(p) || fe_is_zero(&p->y)) {
            jac_inf(r);
            return;
        }
        cl_ecp_nistz256_point_double((ClNistzPoint *)r,
                                     (const ClNistzPoint *)p);
        return;
    }
#endif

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

#if FE256_NISTZ
    if (fe_is_p256(c)) {
        if (jac_is_inf(p)) {
            *r = *q;
            return;
        }
        if (jac_is_inf(q)) {
            *r = *p;
            return;
        }
        cl_ecp_nistz256_point_add((ClNistzPoint *)r, (const ClNistzPoint *)p,
                                  (const ClNistzPoint *)q);
        return;
    }
#endif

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

/* Q 为仿射（Z = R = Mont(1)）时的混合加点；调用方跳过无穷远表项。 */
FE_ALWAYS_INLINE void jac_add_mixed_xy(Jac *r, const Jac *p, const Fe *qx,
                                       const Fe *qy, const FeCtx *c)
{
    Fe z1z1, u2, s2, h, hh, hhh, rc, v, t, x3, y3, z3;

#if FE256_NISTZ
    if (fe_is_p256(c)) {
        ClNistzAffine b;

        if (jac_is_inf(p)) {
            r->x = *qx;
            r->y = *qy;
            r->z = *(const Fe *)c->one;
            return;
        }
        memcpy(b.X, qx->v, 32);
        memcpy(b.Y, qy->v, 32);
        cl_ecp_nistz256_point_add_affine((ClNistzPoint *)r,
                                         (const ClNistzPoint *)p, &b);
        return;
    }
#endif

    if (jac_is_inf(p)) {
        r->x = *qx;
        r->y = *qy;
        r->z = *(const Fe *)c->one;
        return;
    }

    fe_sqr(&z1z1, &p->z, c);
    fe_mul(&u2, qx, &z1z1, c);
    fe_mul(&t, &p->z, &z1z1, c);
    fe_mul(&s2, qy, &t, c);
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

static void jac_add_mixed(Jac *r, const Jac *p, const Jac *q, const FeCtx *c)
{
    if (jac_is_inf(q)) {
        *r = *p;
        return;
    }
    jac_add_mixed_xy(r, p, &q->x, &q->y, c);
}

static void jac_sub(Jac *r, const Jac *p, const Jac *q, const FeCtx *c)
{
    Fe zero;
    Jac nq;

    memset(&zero, 0, sizeof(zero));
    nq = *q;
    fe_sub(&nq.y, &zero, &q->y, c);
    jac_add(r, p, &nq, c);
}

/* 连续平方 n 次。n >= 1；r 与 a 可以是同一元素。 */
static void fe_sqrn(Fe *r, const Fe *a, int n, const FeCtx *c)
{
    fe_sqr(r, a, c);
    while (--n > 0)
        fe_sqr(r, r, c);
}

/*
 * P-256 域求逆 a^{p-2}，仅用于仿射 Z^{-1}（以及同一域上的批量仿射）。
 * p-2 = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFD
 * 255 次平方 + 13 次乘法：先做出 x^(2^32-1) 与 x^(2^32-3)，再按 32-bit 窗口拼指数。
 */
static void fe_inv_p256(Fe *r, const Fe *a, const FeCtx *c)
{
    Fe t, x3, x12, x13, x15, x253, x255, x65533, x65535, x32, xfd, acc;

    fe_sqr(&t, a, c);             /* x^2 */
    fe_mul(&x3, &t, a, c);        /* x^3 = 2^2-1 */
    fe_sqr(&t, &x3, c);
    fe_sqr(&x12, &t, c);          /* x^12 */
    fe_mul(&x15, &x12, &x3, c);   /* 2^4-1 */
    fe_mul(&x13, &x12, a, c);     /* 2^4-3 */

    fe_sqrn(&t, &x15, 4, c);      /* x^240 */
    fe_mul(&x255, &t, &x15, c);   /* 2^8-1 */
    fe_mul(&x253, &t, &x13, c);   /* 2^8-3 */

    fe_sqrn(&t, &x255, 8, c);
    fe_mul(&x65535, &t, &x255, c); /* 2^16-1 */
    fe_mul(&x65533, &t, &x253, c); /* 2^16-3 */

    fe_sqrn(&t, &x65535, 16, c);
    fe_mul(&x32, &t, &x65535, c);  /* 2^32-1 */
    fe_mul(&xfd, &t, &x65533, c);  /* 2^32-3 = 0xFFFFFFFD */

    /* 顶窗已经在 x32 里，再平方 224 次把低位窗口乘进去。 */
    acc = x32;
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, a, c);      /* bit 192 */
    fe_sqrn(&acc, &acc, 96, c);    /* bits 191..96 = 0 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &x32, c);   /* bits 95..64 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &x32, c);   /* bits 63..32 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &xfd, c);   /* bits 31..0 */
    *r = acc;
}

/*
 * SM2 域求逆 a^{p-2}，仅用于仿射 Z^{-1}。
 * p-2 = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFD
 * 255 次平方 + 16 次乘法：先做出 x^(2^32-1)、x^(2^32-2)、x^(2^32-3)，
 * 再按 8 个 32-bit 窗拼指数。阶 n 不会命中 fe_is_sm2。
 */
static void fe_inv_sm2(Fe *r, const Fe *a, const FeCtx *c)
{
    Fe t, x3, x12, x13, x15, x253, x255, x65533, x65535, x32, xfd, xfe, acc;

    fe_sqr(&t, a, c);             /* x^2 */
    fe_mul(&x3, &t, a, c);        /* x^3 = 2^2-1 */
    fe_sqr(&t, &x3, c);
    fe_sqr(&x12, &t, c);          /* x^12 */
    fe_mul(&x15, &x12, &x3, c);   /* 2^4-1 */
    fe_mul(&x13, &x12, a, c);     /* 2^4-3 */

    fe_sqrn(&t, &x15, 4, c);
    fe_mul(&x255, &t, &x15, c);   /* 2^8-1 */
    fe_mul(&x253, &t, &x13, c);   /* 2^8-3 */

    fe_sqrn(&t, &x255, 8, c);
    fe_mul(&x65535, &t, &x255, c); /* 2^16-1 */
    fe_mul(&x65533, &t, &x253, c); /* 2^16-3 */

    fe_sqrn(&t, &x65535, 16, c);
    fe_mul(&x32, &t, &x65535, c); /* 2^32-1 = 0xFFFFFFFF */
    fe_mul(&xfd, &t, &x65533, c); /* 2^32-3 = 0xFFFFFFFD */
    fe_mul(&xfe, &xfd, a, c);     /* 2^32-2 = 0xFFFFFFFE */

    /* 顶窗 0xFFFFFFFE 已在低位，再平方 224 次把其余 7 个窗乘进去。 */
    acc = xfe;
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &x32, c); /* bits 223..192 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &x32, c); /* bits 191..160 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &x32, c); /* bits 159..128 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &x32, c); /* bits 127..96 */
    fe_sqrn(&acc, &acc, 32, c);  /* bits 95..64 = 0 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &x32, c); /* bits 63..32 */
    fe_sqrn(&acc, &acc, 32, c);
    fe_mul(&acc, &acc, &xfd, c); /* bits 31..0 */
    *r = acc;
}

/* r = a^{m-2}。P-256 / SM2 域走短加法链；其余模数（含阶 n）用 5-bit 窗口。 */
static void fe_inv(Fe *r, const Fe *a, const FeCtx *c)
{
    enum { WIN = 5, TAB = 1 << (WIN - 1) };
    Fe pm2, acc, a2, tab[TAB];
    uint64_t borrow = 2;
    int i, bit, started = 0;

    if (fe_is_p256(c)) {
        fe_inv_p256(r, a, c);
        return;
    }
    if (fe_is_sm2(c)) {
        fe_inv_sm2(r, a, c);
        return;
    }

    for (i = 0; i < 4; i++) {
        unsigned __int128 v = (unsigned __int128)c->mod[i] - borrow;
        pm2.v[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }

    /* 窗口最高位为 1，val 必为奇数：tab[i] = a^(2i+1)。 */
    tab[0] = *a;
    fe_sqr(&a2, a, c);
    for (i = 1; i < TAB; i++)
        fe_mul(&tab[i], &tab[i - 1], &a2, c);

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
                fe_mul(&acc, &acc, &tab[val >> 1], c);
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
    if (!fe256_solinas_curve(c))
        fe_from_mont(&xn, &xr, c);
    else
        xn = xr;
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
    if (!fe256_solinas_curve(c)) {
        fe_from_mont(&xn, &xr, c);
        fe_from_mont(&yn, &yr, c);
    } else {
        xn = xr;
        yn = yr;
    }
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
    if (fe256_solinas_curve(c)) {
        /* 规范表示：Fe 直接用规范余数，仿射点 z=1 */
        out->x = x;
        out->y = y;
        memset(&z, 0, sizeof(z));
        z.v[0] = 1;
        out->z = z;
        return 0;
    }
    fe_to_mont(&out->x, &x, c);
    fe_to_mont(&out->y, &y, c);
    memset(&z, 0, sizeof(z));
    z.v[0] = 1;
    fe_to_mont(&out->z, &z, c);
    return 0;
}

/* 表项仿射化（Montgomery 批量求逆，一次 fe_inv） */
static int batch_affine(Jac *tab, int n, const FeCtx *c)
{
    Fe small_acc[64];
    int small_idx[64];
    Fe *acc = small_acc;
    int *idx = small_idx;
    Fe inv, zinv, z2, z3, xr, yr;
    int m = 0;
    int i;

    if (n > 64) {
        acc = (Fe *)malloc(sizeof(*acc) * (size_t)n);
        idx = (int *)malloc(sizeof(*idx) * (size_t)n);
        if (acc == NULL || idx == NULL) {
            free(acc);
            free(idx);
            return -1; /* 调用方不得把非仿射表送入 mixed 加法 */
        }
    }

    for (i = 0; i < n && m < n; i++) {
        if (jac_is_inf(&tab[i]))
            continue;
        idx[m] = i;
        if (m == 0)
            acc[0] = tab[i].z;
        else
            fe_mul(&acc[m], &acc[m - 1], &tab[i].z, c);
        m++;
    }
    if (m == 0) {
        if (n > 64) {
            free(acc);
            free(idx);
        }
        return 0;
    }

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

    if (n > 64) {
        free(acc);
        free(idx);
    }
    return 0;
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

static atomic_int *g_ready_for(const EccCurve *curve)
{
    if (curve->algorithm == AsymmetricECC256)
        return &g_p256_ready;
    if (curve->algorithm == AsymmetricSM2)
        return &g_sm2_ready;
    return NULL;
}

/* 通用 comb：T[i] = Σ i_t·2^(t·SPAN)·P，Gray 码每次只改一个 gpow */
static int build_comb(Affine *out, const Jac *base, int teeth, int span,
                      const FeCtx *ctx)
{
    Jac local[64];
    Jac *tab = local;
    Jac gpow[QCOMB_TEETH], tmp;
    int tab_n = 1 << teeth;
    int i, t, b, rc = 0;

    if (teeth <= 0 || teeth > QCOMB_TEETH)
        return -1;
    if (tab_n > 64) {
        tab = (Jac *)malloc(sizeof(*tab) * (size_t)tab_n);
        if (tab == NULL)
            return -1;
    }
    gpow[0] = *base;
    for (t = 1; t < teeth; t++) {
        gpow[t] = gpow[t - 1];
        for (b = 0; b < span; b++) {
            jac_dbl(&tmp, &gpow[t], ctx);
            gpow[t] = tmp;
        }
    }

    jac_inf(&tab[0]);
    for (i = 1; i < tab_n; i++) {
        int gray = i ^ (i >> 1);
        int prev = (i - 1) ^ ((i - 1) >> 1);
        int changed = gray ^ prev;

        t = 0;
        while ((changed & 1) == 0) {
            changed >>= 1;
            t++;
        }
        if (gray & (1 << t))
            jac_add(&tab[gray], &tab[prev], &gpow[t], ctx);
        else
            jac_sub(&tab[gray], &tab[prev], &gpow[t], ctx);
    }
    if (batch_affine(tab, tab_n, ctx) != 0) {
        rc = -1;
        goto done;
    }
    for (i = 0; i < tab_n; i++) {
        out[i].x = tab[i].x;
        out[i].y = tab[i].y;
    }
done:
    if (tab != local) {
        cl_secure_zero(tab, sizeof(*tab) * (size_t)tab_n);
        free(tab);
    }
    return rc;
}

static void key_comb_lock(void)
{
    while (atomic_flag_test_and_set_explicit(&g_key_comb_lock,
                                            memory_order_acquire)) {
    }
}

static void key_comb_unlock(void)
{
    atomic_flag_clear_explicit(&g_key_comb_lock, memory_order_release);
}

/* 表项 [i][d-1] = d·256^i·G（d=1..128）；进位点 = 2^256·G。 */
static int build_w8_base(Affine (*base)[W8_DIG], Affine *carry, const Jac *g0,
                         const FeCtx *ctx)
{
    Jac *w;
    Jac b, tmp;
    int i, d, s;
    int rc = 0;

    w = (Jac *)malloc(sizeof(*w) * (size_t)W8_DIG);
    if (w == NULL)
        return -1;
    b = *g0;
    for (i = 0; i < W8_LIMBS; i++) {
        w[0] = b;
        for (d = 1; d < W8_DIG; d++) {
            jac_add(&tmp, &w[d - 1], &b, ctx);
            w[d] = tmp;
        }
        if (batch_affine(w, W8_DIG, ctx) != 0) {
            rc = -1;
            goto done;
        }
        for (d = 0; d < W8_DIG; d++) {
            base[i][d].x = w[d].x;
            base[i][d].y = w[d].y;
        }
        for (s = 0; s < 8; s++) {
            jac_dbl(&tmp, &b, ctx);
            b = tmp;
        }
    }
    if (batch_affine(&b, 1, ctx) != 0) {
        rc = -1;
        goto done;
    }
    carry->x = b.x;
    carry->y = b.y;
done:
    free(w);
    return rc;
}

int fe256_build_g_window(const EccCurve *curve)
{
    FeCtx ctx;
    atomic_int *ready;
    Jac g;
    EccPoint g_aff;
    Affine (*base)[W8_DIG];
    Affine *carry;
    int rc = 0;

    if (!fe256_curve_ok(curve) || !curve->a_is_minus3)
        return -1;
    if (curve->algorithm == AsymmetricECC256) {
        base = g_p256_base;
        carry = &g_p256_carry;
    } else if (curve->algorithm == AsymmetricSM2) {
        base = g_sm2_base;
        carry = &g_sm2_carry;
    } else {
        return -1;
    }
    ready = g_ready_for(curve);
    if (ready == NULL)
        return -1;
    if (atomic_load_explicit(ready, memory_order_acquire))
        return 0;

    key_comb_lock();
    if (!atomic_load_explicit(ready, memory_order_relaxed)) {
        ctx_from_curve(&ctx, curve);
        bn_copy(&g_aff.x, &curve->gx);
        bn_copy(&g_aff.y, &curve->gy);
        bn_set_u32(&g_aff.z, 1);
        if (load_affine_mont(&g, &g_aff, curve, &ctx) != 0 ||
            build_w8_base(base, carry, &g, &ctx) != 0)
            rc = -1;
        if (rc == 0)
            atomic_store_explicit(ready, 1, memory_order_release);
    }
    key_comb_unlock();
    return rc;
}

static int comb_digit(const Bn *k, int j, int teeth, int span)
{
    int i;
    int idx = 0;

    for (i = 0; i < teeth; i++)
        idx |= bn_get_bit(k, j + i * span) << i;
    return idx;
}

static int scalar_mul_comb(Jac *out, const Bn *k, const Affine *tab,
                           int teeth, int span, const FeCtx *c)
{
    Jac acc, tmp, *cur, *nxt, *swp;
    int j;
    int started = 0;

    jac_inf(&acc);
    cur = &acc;
    nxt = &tmp;
    for (j = span - 1; j >= 0; j--) {
        int idx = comb_digit(k, j, teeth, span);

        if (!started) {
            if (idx == 0)
                continue;
            cur->x = tab[idx].x;
            cur->y = tab[idx].y;
            cur->z = *(const Fe *)c->one;
            started = 1;
            continue;
        }
        jac_dbl(nxt, cur, c);
        swp = cur;
        cur = nxt;
        nxt = swp;
        if (idx != 0) {
            jac_add_mixed_xy(nxt, cur, &tab[idx].x, &tab[idx].y, c);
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

/* 字节有符号重编码：digit[i] ∈ [-128,127]，digit[32] 为 2^256 进位（0 或 1）。 */
static void recode_w8(int digit[W8_LIMBS + 1], const Bn *k)
{
    int carry = 0;
    int i;

    for (i = 0; i < W8_LIMBS; i++) {
        int bit = i * 8;
        int limb = bit >> 5;
        int sh = bit & 31;
        int e = carry;

        if (limb < k->n)
            e += (int)((k->limb[limb] >> sh) & 0xffu);
        if (e >= 128) {
            e -= 256;
            carry = 1;
        } else {
            carry = 0;
        }
        digit[i] = e;
    }
    digit[W8_LIMBS] = carry;
}

/*
 * 固定基热路径混合加：跳过 infinity / 倍点分支。
 * w8 表项位于不同 2^{8i}·G 轨道，运行中 h=0 概率可忽略；首个非零 digit
 * 已把累加器从无穷远种下。
 */
FE_ALWAYS_INLINE void jac_add_mixed_xy_fast(Jac *r, const Jac *p, const Fe *qx,
                                            const Fe *qy, const FeCtx *c)
{
    Fe z1z1, u2, s2, h, hh, hhh, rc, v, t, x3, y3, z3;

    fe_sqr(&z1z1, &p->z, c);
    fe_mul(&u2, qx, &z1z1, c);
    fe_mul(&t, &p->z, &z1z1, c);
    fe_mul(&s2, qy, &t, c);
    fe_sub(&h, &u2, &p->x, c);
    fe_sub(&rc, &s2, &p->y, c);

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

#if defined(__GNUC__) || defined(__clang__)
/* P-256 混合加：优先 nistz 融合 asm；否则 mul/sqr_mont + 专用 add/sub */
FE_ALWAYS_INLINE void jac_add_mixed_xy_p256(Jac *r, const Jac *p, const Fe *qx,
                                             const Fe *qy)
{
#if FE256_NISTZ
    ClNistzAffine b;

    memcpy(b.X, qx->v, 32);
    memcpy(b.Y, qy->v, 32);
    cl_ecp_nistz256_point_add_affine((ClNistzPoint *)r, (const ClNistzPoint *)p,
                                     &b);
#else
    uint64_t z1z1[4], u2[4], s2[4], h[4], hh[4], hhh[4], rc[4], v[4], t[4];
    uint64_t x3[4], y3[4], z3[4];

    fe_p256_sqr_mont(z1z1, p->z.v);
    fe_p256_mul_mont(u2, qx->v, z1z1);
    fe_p256_mul_mont(t, p->z.v, z1z1);
    fe_p256_mul_mont(s2, qy->v, t);
    fe_p256_sub(h, u2, p->x.v);
    fe_p256_sub(rc, s2, p->y.v);

    fe_p256_sqr_mont(hh, h);
    fe_p256_mul_mont(hhh, h, hh);
    fe_p256_mul_mont(v, p->x.v, hh);

    fe_p256_sqr_mont(x3, rc);
    fe_p256_sub(x3, x3, hhh);
    fe_p256_sub(x3, x3, v);
    fe_p256_sub(x3, x3, v);

    fe_p256_sub(t, v, x3);
    fe_p256_mul_mont(y3, rc, t);
    fe_p256_mul_mont(t, p->y.v, hhh);
    fe_p256_sub(y3, y3, t);

    fe_p256_mul_mont(z3, p->z.v, h);

    memcpy(r->x.v, x3, sizeof(x3));
    memcpy(r->y.v, y3, sizeof(y3));
    memcpy(r->z.v, z3, sizeof(z3));
#endif
}
#endif

/* 在线：最多 33 次混合加，没有倍点。标量超过 256 位时先约到阶上。 */
static int scalar_mul_g_w8(Jac *out, const Bn *k, const EccCurve *curve,
                           const FeCtx *c, const Affine *base,
                           const Affine *carry)
{
    int digit[W8_LIMBS + 1];
    Bn kred;
    const Bn *ks = k;
    Jac acc, tmp, *cur, *nxt, *swp;
    int i;
    int seeded = 0;

    if (bn_bitlen(k) > 256) {
        if (bn_mod(&kred, k, &curve->n) != 0)
            return CryptoErrInternal;
        ks = &kred;
    }
    recode_w8(digit, ks);

    jac_inf(&acc);
    cur = &acc;
    nxt = &tmp;
    for (i = W8_LIMBS - 1; i >= 0; i--) {
        int d = digit[i];
        int ad;
        Fe y;
        const Fe *py;
        const Affine *pt;

        if (d == 0)
            continue;
        ad = d < 0 ? -d : d;
        pt = &base[(size_t)i * W8_DIG + (size_t)(ad - 1)];
        if (d < 0) {
#if defined(__GNUC__) || defined(__clang__)
            if (curve->algorithm == AsymmetricECC256) {
                fe_p256_neg(y.v, pt->y.v);
            } else
#endif
            {
                fe_neg(&y, &pt->y, c);
            }
            py = &y;
        } else {
            py = &pt->y;
        }
        if (!seeded) {
            nxt->x = pt->x;
            nxt->y = *py;
            nxt->z = *(const Fe *)c->one;
            seeded = 1;
        } else {
#if defined(__GNUC__) || defined(__clang__)
            if (curve->algorithm == AsymmetricECC256)
                jac_add_mixed_xy_p256(nxt, cur, &pt->x, py);
            else
#endif
                jac_add_mixed_xy_fast(nxt, cur, &pt->x, py, c);
        }
        swp = cur;
        cur = nxt;
        nxt = swp;
    }
    if (digit[W8_LIMBS] != 0) {
        if (!seeded) {
            cur->x = carry->x;
            cur->y = carry->y;
            cur->z = *(const Fe *)c->one;
        } else {
#if defined(__GNUC__) || defined(__clang__)
            if (curve->algorithm == AsymmetricECC256)
                jac_add_mixed_xy_p256(nxt, cur, &carry->x, &carry->y);
            else
#endif
                jac_add_mixed_xy_fast(nxt, cur, &carry->x, &carry->y, c);
            cur = nxt;
        }
    }
    *out = *cur;
    return 0;
}

static int scalar_mul_g(Jac *out, const Bn *k, const EccCurve *curve,
                        const FeCtx *c)
{
    /*
     * 固定基：Apple Silicon 上 w8 索引表（~32 次混合加）快于 booth-w7
     * 常数时间 gather（每窗扫 64 项）；混合加本身走 nistz 融合 asm。
     */
    if (curve->algorithm == AsymmetricECC256)
        return scalar_mul_g_w8(out, k, curve, c, &g_p256_base[0][0],
                               &g_p256_carry);
    if (curve->algorithm == AsymmetricSM2)
        return scalar_mul_g_w8(out, k, curve, c, &g_sm2_base[0][0],
                               &g_sm2_carry);
    return CryptoErrInternal;
}

void fe256_key_clear(EccKey *key)
{
    if (key == NULL)
        return;
    key_comb_lock();
    if (key->fe_comb != NULL) {
        cl_secure_zero(key->fe_comb, sizeof(FeKeyComb));
        free(key->fe_comb);
        key->fe_comb = NULL;
    }
    cl_secure_zero(key->sm2_inv_1pd, sizeof(key->sm2_inv_1pd));
    key->sm2_inv_ready = 0;
    cl_secure_zero(key->sm2_za, sizeof(key->sm2_za));
    cl_secure_zero(key->sm2_za_id, sizeof(key->sm2_za_id));
    key->sm2_za_id_len = 0;
    key->sm2_za_ready = 0;
    key->fe_var_seen = 0;
    key_comb_unlock();
}

/* 返回不可变表；构建失败返回 NULL，调用方回退到一次性窗口。 */
static const FeKeyComb *key_comb_get(const EccKey *peer, const EccCurve *curve)
{
    FeKeyComb *comb;
    EccKey *mutable_peer = (EccKey *)peer; /* 惰性缓存不改变公钥语义 */
    FeCtx ctx;
    Jac base;

    if (peer == NULL || curve == NULL || peer->curve != curve ||
        !fe256_curve_ok(curve) || ecc_point_is_infinity(&peer->pub))
        return NULL;

    key_comb_lock();
    comb = (FeKeyComb *)peer->fe_comb;
    if (comb != NULL) {
        key_comb_unlock();
        return comb;
    }

    comb = (FeKeyComb *)calloc(1, sizeof(*comb));
    if (comb == NULL) {
        key_comb_unlock();
        return NULL;
    }
    ctx_from_curve(&ctx, curve);
    if (load_affine_mont(&base, &peer->pub, curve, &ctx) != 0 ||
        build_comb(comb->tab, &base, QCOMB_TEETH, QCOMB_SPAN, &ctx) != 0) {
        cl_secure_zero(comb, sizeof(*comb));
        free(comb);
        key_comb_unlock();
        return NULL;
    }
    mutable_peer->fe_comb = comb;
    key_comb_unlock();
    return comb;
}

static int point_mul_g_jac(Jac *acc, const Bn *k, const EccCurve *curve,
                           FeCtx *ctx)
{
    if (fe256_build_g_window(curve) != 0)
        return CryptoErrInternal;
    ctx_from_curve(ctx, curve);
    return scalar_mul_g(acc, k, curve, ctx);
}

int fe256_point_mul_g_xy(Bn *x, Bn *y, const Bn *k, const EccCurve *curve)
{
    FeCtx ctx;
    Jac acc;

    if (x == NULL || y == NULL || !fe256_curve_ok(curve))
        return CryptoErrInternal;
    if (bn_is_zero(k))
        return CryptoErrKey;
    if (point_mul_g_jac(&acc, k, curve, &ctx) != CryptoOK)
        return CryptoErrInternal;
    if (jac_to_affine_bn(x, y, &acc, &ctx) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}

int fe256_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve)
{
    FeCtx ctx;
    Jac acc;
    Bn x, y;

    if (!fe256_curve_ok(curve))
        return CryptoErrInternal;
    if (bn_is_zero(k)) {
        ecc_point_set_infinity(r);
        return CryptoOK;
    }
    if (point_mul_g_jac(&acc, k, curve, &ctx) != CryptoOK)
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

static int point_mul_x_cached(Bn *x_out, const Bn *k, const EccPoint *p,
                              const EccKey *peer, const EccCurve *curve)
{
    const FeKeyComb *comb = key_comb_get(peer, curve);
    FeCtx ctx;
    Jac acc;

    if (!fe256_curve_ok(curve) || x_out == NULL)
        return CryptoErrInternal;
    if (bn_is_zero(k) || ecc_point_is_infinity(p))
        return CryptoErrKey;

    ctx_from_curve(&ctx, curve);
    if (comb != NULL) {
        if (scalar_mul_comb(&acc, k, comb->tab, QCOMB_TEETH, QCOMB_SPAN,
                            &ctx) != 0)
            return CryptoErrInternal;
    } else if (fe256_point_mul_jac(&acc, k, p, curve, &ctx) != CryptoOK) {
        return CryptoErrInternal;
    }
    if (jac_is_inf(&acc))
        return CryptoErrKey;
    if (jac_to_affine_x_bn(x_out, &acc, &ctx) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}

int fe256_point_mul_x_key(Bn *x_out, const Bn *k, const EccKey *peer,
                          const EccCurve *curve)
{
    if (peer == NULL)
        return CryptoErrParam;
    return point_mul_x_cached(x_out, k, &peer->pub, peer, curve);
}

int fe256_point_mul_x(Bn *x_out, const Bn *k, const EccPoint *p,
                      const EccCurve *curve)
{
    return point_mul_x_cached(x_out, k, p, NULL, curve);
}

static int point_is_g(const EccPoint *p, const EccCurve *curve)
{
    return bn_is_one(&p->z) && bn_cmp(&p->x, &curve->gx) == 0 &&
           bn_cmp(&p->y, &curve->gy) == 0;
}

/* 验签热路径：u1·G 走固定基表，u2·Q 走 comb 或奇数窗，再相加 */
static int fe256_mul2_g_var(EccPoint *r, const Bn *k1, const Bn *k2,
                            const EccPoint *q, const EccKey *peer,
                            const EccCurve *curve)
{
    FeCtx ctx;
    Jac gacc, qacc, sum;
    Jac base, twop, tab[VODD];
    const FeKeyComb *qcomb;
    Bn x, y;
    int t;

    qcomb = key_comb_get(peer, curve);

    if (fe256_build_g_window(curve) != 0)
        return CryptoErrInternal;
    ctx_from_curve(&ctx, curve);

    if (!bn_is_zero(k1)) {
        if (scalar_mul_g(&gacc, k1, curve, &ctx) != 0)
            return CryptoErrInternal;
    } else {
        jac_inf(&gacc);
    }

    if (bn_is_zero(k2) || ecc_point_is_infinity(q)) {
        jac_inf(&qacc);
    } else if (qcomb != NULL) {
        if (scalar_mul_comb(&qacc, k2, qcomb->tab, QCOMB_TEETH,
                            QCOMB_SPAN, &ctx) != 0)
            return CryptoErrInternal;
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

int fe256_mul2_g_key(EccPoint *r, const Bn *k1, const Bn *k2,
                     const EccKey *peer, const EccCurve *curve)
{
    if (peer == NULL)
        return CryptoErrParam;
    return fe256_mul2_g_var(r, k1, k2, &peer->pub, peer, curve);
}

/*
 * 长期公钥：已有 comb 直接用，没有就建一次。
 * 临时公钥：第一次只走 5-bit 奇数窗（不付 256 点 comb 的构建）；
 * 同一把密钥再次作为临时基点时才建 comb，之后不再重建。
 */
static int kap_mul_base(Jac *out, const Bn *k, const EccKey *peer, int ephemeral,
                        const EccCurve *curve, FeCtx *ctx)
{
    const FeKeyComb *comb = NULL;
    int build = 0;

    if (bn_is_zero(k)) {
        jac_inf(out);
        return 0;
    }

    if (!ephemeral) {
        comb = key_comb_get(peer, curve);
    } else {
        key_comb_lock();
        comb = (const FeKeyComb *)peer->fe_comb;
        if (comb == NULL) {
            if (peer->fe_var_seen)
                build = 1;
            else
                ((EccKey *)peer)->fe_var_seen = 1;
        }
        key_comb_unlock();
        if (comb == NULL && build)
            comb = key_comb_get(peer, curve);
    }

    if (comb != NULL)
        return scalar_mul_comb(out, k, comb->tab, QCOMB_TEETH, QCOMB_SPAN, ctx);
    if (fe256_point_mul_jac(out, k, &peer->pub, curve, ctx) != CryptoOK)
        return -1;
    return 0;
}

/*
 * SM2 KAP 热路径：shared = [t]PB + [t·x̄B]RB。
 * 长期点走 comb（复用则不重建）；临时点首次走一次性奇数窗。
 * 两路 Jacobian 相加后只做一次求逆。
 */
int fe256_kap_shared(EccPoint *r, const Bn *t, const Bn *t2,
                     const EccKey *pb, const EccKey *rb, const EccCurve *curve)
{
    FeCtx ctx;
    Jac acc_pb, acc_rb, sum;
    Bn x, y;
    int ok = 0;

    if (r == NULL || t == NULL || t2 == NULL || pb == NULL || rb == NULL ||
        !fe256_curve_ok(curve))
        return CryptoErrParam;
    if (bn_is_zero(t) && bn_is_zero(t2)) {
        ecc_point_set_infinity(r);
        return CryptoErrKey;
    }

    jac_inf(&acc_pb);
    jac_inf(&acc_rb);
    jac_inf(&sum);
    ctx_from_curve(&ctx, curve);
    if (kap_mul_base(&acc_pb, t, pb, 0, curve, &ctx) != 0)
        goto fail;
    if (kap_mul_base(&acc_rb, t2, rb, 1, curve, &ctx) != 0)
        goto fail;

    if (jac_is_inf(&acc_pb))
        sum = acc_rb;
    else if (jac_is_inf(&acc_rb))
        sum = acc_pb;
    else
        jac_add(&sum, &acc_pb, &acc_rb, &ctx);

    if (jac_is_inf(&sum)) {
        ecc_point_set_infinity(r);
        goto done;
    }
    if (jac_to_affine_bn(&x, &y, &sum, &ctx) != 0)
        goto fail;
    bn_copy(&r->x, &x);
    bn_copy(&r->y, &y);
    bn_set_u32(&r->z, 1);
    ok = 1;

fail:
done:
    cl_secure_zero(&acc_pb, sizeof(acc_pb));
    cl_secure_zero(&acc_rb, sizeof(acc_rb));
    cl_secure_zero(&sum, sizeof(sum));
    return ok ? CryptoOK : CryptoErrInternal;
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
        return fe256_mul2_g_var(r, k1, k2, p2, NULL, curve);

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

/* 阶上 Montgomery：t = (d + x̄_self·r) mod n，t2 = (t·x̄_peer) mod n。 */
int fe256_sm2_kap_scalars(Bn *t, Bn *t2, const Bn *d, const Bn *r,
                          const Bn *xbar_self, const Bn *xbar_peer,
                          const EccCurve *curve)
{
    FeCtx ctx;
    Fe dn, rn, xs, xp, dm, rm, xsm, xpm, prod, tm, t2m, out;

    if (t == NULL || t2 == NULL || d == NULL || r == NULL ||
        xbar_self == NULL || xbar_peer == NULL ||
        !fe256_curve_ok(curve) || curve->order_mont.n != 8)
        return -1;

    ctx_from_order(&ctx, curve);
    fe_from_bn(&dn, d);
    fe_from_bn(&rn, r);
    fe_from_bn(&xs, xbar_self);
    fe_from_bn(&xp, xbar_peer);
    fe_to_mont(&dm, &dn, &ctx);
    fe_to_mont(&rm, &rn, &ctx);
    fe_to_mont(&xsm, &xs, &ctx);
    fe_to_mont(&xpm, &xp, &ctx);
    fe_mul(&prod, &xsm, &rm, &ctx);
    fe_add(&tm, &dm, &prod, &ctx);
    fe_mul(&t2m, &tm, &xpm, &ctx);
    fe_from_mont(&out, &tm, &ctx);
    fe_to_bn(t, &out);
    fe_from_mont(&out, &t2m, &ctx);
    fe_to_bn(t2, &out);

    cl_secure_zero(&dn, sizeof(dn));
    cl_secure_zero(&rn, sizeof(rn));
    cl_secure_zero(&xs, sizeof(xs));
    cl_secure_zero(&xp, sizeof(xp));
    cl_secure_zero(&dm, sizeof(dm));
    cl_secure_zero(&rm, sizeof(rm));
    cl_secure_zero(&xsm, sizeof(xsm));
    cl_secure_zero(&xpm, sizeof(xpm));
    cl_secure_zero(&prod, sizeof(prod));
    cl_secure_zero(&tm, sizeof(tm));
    cl_secure_zero(&t2m, sizeof(t2m));
    cl_secure_zero(&out, sizeof(out));
    return 0;
}

/* ==== 常数时间模 n 求逆：二进制 EGCD，固定 512 轮 ====
 * 与 Fermat 链相比省去模 n 通用 Montgomery 的逐轮开销（实测 23.1µs vs
 * 26.6µs）。正确性前提：m 为奇数且 gcd(a,m)=1；ECDSA/SM2 的阶 n 为素数，
 * 且入口已拒绝 a==0。
 * 安全上界：记 Q=bitlen(u)+bitlen(v)，每轮 Q 至少减 1（折半必减 1，
 * “双奇数先减后折”减 ≥1），初值 Q≤512，收敛于 u==1 或 v==1（此时 Q≥2），
 * 故 512 轮可证明覆盖最坏情形。全程掩码选择、无分支，轮数固定，
 * 不泄露输入的任何比特。
 * CRYPTOLIB_FE256_NO_CT_EGCD 定义时整体禁用（回退 Fermat 链）。 */
#if !defined(CRYPTOLIB_FE256_NO_CT_EGCD)
static void fe_half_m(uint64_t r[4], const uint64_t a[4], const uint64_t m[4])
{
    uint64_t t[4], carry = 0;
    uint64_t mask = (uint64_t)0 - (a[0] & 1u);
    int i;

    /* a 奇：a+m（偶）；a 偶：a。整体右移 1 位即 a·2⁻¹ mod m。 */
    for (i = 0; i < 4; i++) {
        unsigned __int128 w =
            (unsigned __int128)a[i] + (m[i] & mask) + carry;
        t[i] = (uint64_t)w;
        carry = (uint64_t)(w >> 64);
    }
    r[0] = (t[0] >> 1) | (t[1] << 63);
    r[1] = (t[1] >> 1) | (t[2] << 63);
    r[2] = (t[2] >> 1) | (t[3] << 63);
    r[3] = (t[3] >> 1) | (carry << 63);
}

static void fe_sub_m(uint64_t r[4], const uint64_t a[4],
                     const uint64_t b[4], const uint64_t m[4])
{
    uint64_t d[4], s[4], borrow = 0, carry = 0, mask;
    int i;

    for (i = 0; i < 4; i++) {
        unsigned __int128 w = (unsigned __int128)a[i] - b[i] - borrow;
        d[i] = (uint64_t)w;
        borrow = (uint64_t)((w >> 64) ? 1 : 0);
    }
    for (i = 0; i < 4; i++) {
        unsigned __int128 w = (unsigned __int128)d[i] + m[i] + carry;
        s[i] = (uint64_t)w;
        carry = (uint64_t)(w >> 64);
    }
    mask = (uint64_t)0 - borrow;
    for (i = 0; i < 4; i++)
        r[i] = (d[i] & ~mask) | (s[i] & mask);
}

static void fe_ct_inv_n(uint64_t r[4], const uint64_t a[4],
                        const uint64_t m[4])
{
    uint64_t u[4], v[4], x1[4], x2[4];
    int i, j;

    for (j = 0; j < 4; j++) {
        u[j] = a[j];
        v[j] = m[j];
    }
    memset(x1, 0, sizeof(x1));
    memset(x2, 0, sizeof(x2));
    x1[0] = 1;

    for (i = 0; i < 512; i++) {
        uint64_t eu = u[0] & 1u, ev = v[0] & 1u;
        uint64_t du[4], dv[4], b1 = 0, b2 = 0;
        uint64_t z, eq, ge, both, ms, ms_ge, ms_lt, mu, mv;
        uint64_t hu[4], hv[4], hsu[4], hsv[4];
        uint64_t h1[4], h2[4], t1[4], t2[4], s1[4], s2[4];

        for (j = 0; j < 4; j++) {
            unsigned __int128 w;

            w = (unsigned __int128)u[j] - v[j] - b1;
            du[j] = (uint64_t)w;
            b1 = (uint64_t)((w >> 64) ? 1 : 0);
            w = (unsigned __int128)v[j] - u[j] - b2;
            dv[j] = (uint64_t)w;
            b2 = (uint64_t)((w >> 64) ? 1 : 0);
        }
        /* u==v（即 gcd，仅可能为 1）时跳过减法，防止原地踏步 */
        z = du[0] | du[1] | du[2] | du[3] | b1;
        eq = (uint64_t)0 - (uint64_t)(z == 0);
        ge = (uint64_t)0 - (uint64_t)(b1 == 0);
        both = (uint64_t)0 - (eu & ev);
        ms = both & ~eq;
        ms_ge = ms & ge;
        ms_lt = ms & ~ge;
        mu = (uint64_t)0 - (eu ^ 1u);
        mv = (uint64_t)0 - ((ev ^ 1u) & eu);

        for (j = 0; j < 4; j++) {
            uint64_t nu = (j < 3) ? (u[j + 1] << 63) : 0;
            uint64_t nv = (j < 3) ? (v[j + 1] << 63) : 0;
            uint64_t ndu = (j < 3) ? (du[j + 1] << 63) : 0;
            uint64_t ndv = (j < 3) ? (dv[j + 1] << 63) : 0;

            hu[j] = (u[j] >> 1) | nu;
            hv[j] = (v[j] >> 1) | nv;
            hsu[j] = (du[j] >> 1) | ndu;
            hsv[j] = (dv[j] >> 1) | ndv;
        }
        fe_half_m(h1, x1, m);
        fe_half_m(h2, x2, m);
        fe_sub_m(t1, x1, x2, m);
        fe_half_m(s1, t1, m);
        fe_sub_m(t2, x2, x1, m);
        fe_half_m(s2, t2, m);

        for (j = 0; j < 4; j++) {
            uint64_t ku = ~(mu | ms_ge);
            uint64_t kv = ~(mv | ms_lt);

            u[j] = (u[j] & ku) | (hu[j] & mu) | (hsu[j] & ms_ge);
            v[j] = (v[j] & kv) | (hv[j] & mv) | (hsv[j] & ms_lt);
            x1[j] = (x1[j] & ku) | (h1[j] & mu) | (s1[j] & ms_ge);
            x2[j] = (x2[j] & kv) | (h2[j] & mv) | (s2[j] & ms_lt);
        }
    }
    {
        uint64_t m1 = (uint64_t)0 -
                      (uint64_t)(u[0] == 1 && (u[1] | u[2] | u[3]) == 0);

        for (j = 0; j < 4; j++)
            r[j] = (x1[j] & m1) | (x2[j] & ~m1);
    }
    cl_secure_zero(u, sizeof(u));
    cl_secure_zero(v, sizeof(v));
    cl_secure_zero(x1, sizeof(x1));
    cl_secure_zero(x2, sizeof(x2));
}
#endif /* !CRYPTOLIB_FE256_NO_CT_EGCD */

#if FE256_NISTZ
/*
 * P-256 阶逆：OpenSSL ecp_nistz256_inv_mod_ord 加法链
 * (https://briansmith.org/ecc-inversion-addition-chains-01#p256_scalar_inversion)
 */
static void fe_ord_inv_p256_nistz(uint64_t r[4], const uint64_t a[4],
                                  const uint64_t rr[4])
{
    enum {
        i_1 = 0,
        i_10,
        i_11,
        i_101,
        i_111,
        i_1010,
        i_1111,
        i_10101,
        i_101010,
        i_101111,
        i_x6,
        i_x8,
        i_x16,
        i_x32
    };
    static const uint64_t one[4] = {1, 0, 0, 0};
    static const struct {
        unsigned char p, i;
    } chain[27] = {
        {32, i_x32},   {6, i_101111}, {5, i_111},    {4, i_11},
        {5, i_1111},   {5, i_10101},  {4, i_101},    {3, i_101},
        {3, i_101},    {5, i_111},    {9, i_101111}, {6, i_1111},
        {2, i_1},      {5, i_1},      {6, i_1111},   {5, i_111},
        {4, i_111},    {5, i_111},    {5, i_101},    {3, i_11},
        {10, i_101111},{2, i_11},     {5, i_11},     {5, i_11},
        {3, i_1},      {7, i_10101},  {6, i_1111}
    };
    uint64_t table[14][4], out[4];
    int i;

    cl_ecp_nistz256_ord_mul_mont(table[i_1], a, rr);

    cl_ecp_nistz256_ord_sqr_mont(table[i_10], table[i_1], 1);
    cl_ecp_nistz256_ord_mul_mont(table[i_11], table[i_1], table[i_10]);
    cl_ecp_nistz256_ord_mul_mont(table[i_101], table[i_11], table[i_10]);
    cl_ecp_nistz256_ord_mul_mont(table[i_111], table[i_101], table[i_10]);
    cl_ecp_nistz256_ord_sqr_mont(table[i_1010], table[i_101], 1);
    cl_ecp_nistz256_ord_mul_mont(table[i_1111], table[i_1010], table[i_101]);
    cl_ecp_nistz256_ord_sqr_mont(table[i_10101], table[i_1010], 1);
    cl_ecp_nistz256_ord_mul_mont(table[i_10101], table[i_10101], table[i_1]);
    cl_ecp_nistz256_ord_sqr_mont(table[i_101010], table[i_10101], 1);
    cl_ecp_nistz256_ord_mul_mont(table[i_101111], table[i_101010],
                                 table[i_101]);
    cl_ecp_nistz256_ord_mul_mont(table[i_x6], table[i_101010],
                                 table[i_10101]);
    cl_ecp_nistz256_ord_sqr_mont(table[i_x8], table[i_x6], 2);
    cl_ecp_nistz256_ord_mul_mont(table[i_x8], table[i_x8], table[i_11]);
    cl_ecp_nistz256_ord_sqr_mont(table[i_x16], table[i_x8], 8);
    cl_ecp_nistz256_ord_mul_mont(table[i_x16], table[i_x16], table[i_x8]);
    cl_ecp_nistz256_ord_sqr_mont(table[i_x32], table[i_x16], 16);
    cl_ecp_nistz256_ord_mul_mont(table[i_x32], table[i_x32], table[i_x16]);

    cl_ecp_nistz256_ord_sqr_mont(out, table[i_x32], 64);
    cl_ecp_nistz256_ord_mul_mont(out, out, table[i_x32]);
    for (i = 0; i < 27; i++) {
        cl_ecp_nistz256_ord_sqr_mont(out, out, chain[i].p);
        cl_ecp_nistz256_ord_mul_mont(out, out, table[chain[i].i]);
    }
    cl_ecp_nistz256_ord_mul_mont(r, out, one);
    cl_secure_zero(table, sizeof(table));
    cl_secure_zero(out, sizeof(out));
}
#endif /* FE256_NISTZ */

int fe256_order_inv(Bn *r, const Bn *a, const EccCurve *curve)
{
    FeCtx ctx;
    Fe an;

    if (!fe256_curve_ok(curve) || curve->order_mont.n != 8)
        return -1;
    if (bn_is_zero(a))
        return -1;

    ctx_from_order(&ctx, curve);
    fe_from_bn(&an, a);
#if FE256_NISTZ
    if (curve->algorithm == AsymmetricECC256) {
        Fe rr;

        fe_from_bn(&rr, &curve->order_mont.rr);
        fe_ord_inv_p256_nistz(an.v, an.v, rr.v);
        fe_to_bn(r, &an);
        cl_secure_zero(&an, sizeof(an));
        cl_secure_zero(&rr, sizeof(rr));
        return 0;
    }
#endif
#if defined(CRYPTOLIB_FE256_NO_CT_EGCD)
    {
        Fe am, inv;

        fe_to_mont(&am, &an, &ctx);
        fe_inv(&inv, &am, &ctx);
        fe_from_mont(&an, &inv, &ctx);
        cl_secure_zero(&am, sizeof(am));
        cl_secure_zero(&inv, sizeof(inv));
    }
#else
    fe_ct_inv_n(an.v, an.v, ctx.mod); /* 原地安全：入口先复制输入 */
#endif
    fe_to_bn(r, &an);
    cl_secure_zero(&an, sizeof(an));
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

int fe256_order_mul(Bn *r, const Bn *a, const Bn *b, const EccCurve *curve)
{
    Bn am_bn, bm_bn, rm_bn;

    if (r == NULL || a == NULL || b == NULL || !fe256_curve_ok(curve) ||
        curve->order_mont.n != 8)
        return -1;
#if FE256_NISTZ
    if (curve->algorithm == AsymmetricECC256) {
        Fe aa, bb, rr, am, bm, rm, out;
        static const uint64_t one[4] = {1, 0, 0, 0};

        fe_from_bn(&aa, a);
        fe_from_bn(&bb, b);
        fe_from_bn(&rr, &curve->order_mont.rr);
        cl_ecp_nistz256_ord_mul_mont(am.v, aa.v, rr.v);
        cl_ecp_nistz256_ord_mul_mont(bm.v, bb.v, rr.v);
        cl_ecp_nistz256_ord_mul_mont(rm.v, am.v, bm.v);
        cl_ecp_nistz256_ord_mul_mont(out.v, rm.v, one);
        fe_to_bn(r, &out);
        cl_secure_zero(&aa, sizeof(aa));
        cl_secure_zero(&bb, sizeof(bb));
        cl_secure_zero(&am, sizeof(am));
        cl_secure_zero(&bm, sizeof(bm));
        cl_secure_zero(&rm, sizeof(rm));
        cl_secure_zero(&out, sizeof(out));
        return 0;
    }
#endif
    mont_to(&am_bn, a, &curve->order_mont);
    mont_to(&bm_bn, b, &curve->order_mont);
    mont_mul(&rm_bn, &am_bn, &bm_bn, &curve->order_mont);
    mont_from(r, &rm_bn, &curve->order_mont);
    cl_secure_zero(&am_bn, sizeof(am_bn));
    cl_secure_zero(&bm_bn, sizeof(bm_bn));
    cl_secure_zero(&rm_bn, sizeof(rm_bn));
    return 0;
}

int fe256_order_add(Bn *r, const Bn *a, const Bn *b, const EccCurve *curve)
{
    if (r == NULL || a == NULL || b == NULL || !fe256_curve_ok(curve))
        return -1;
    bn_add_mod(r, a, b, &curve->n);
    return 0;
}

/* d ∈ [1,n-2] ⇒ 1+d ∈ [2,n-1]。持锁求逆，避免与 fe256_key_clear 交叉写密钥。 */
int fe256_sm2_inv_1pd(Bn *out, const EccKey *key)
{
    EccKey *mut;
    Bn sum, inv;
    int rc = -1;

    if (out == NULL || key == NULL || !key->has_private ||
        key->curve == NULL || key->curve->algorithm != AsymmetricSM2 ||
        !fe256_curve_ok(key->curve))
        return -1;

    mut = (EccKey *)key; /* 惰性缓存，不改变 d 与公钥 */
    key_comb_lock();
    if (mut->sm2_inv_ready) {
        if (bn_from_bytes(out, mut->sm2_inv_1pd, 32) == 0)
            rc = 0;
        key_comb_unlock();
        return rc;
    }

    bn_init(&inv);
    bn_add_u32(&sum, &key->d, 1);
    if (bn_cmp(&sum, &key->curve->n) < 0 &&
        fe256_order_inv(&inv, &sum, key->curve) == 0 &&
        bn_to_bytes(&inv, mut->sm2_inv_1pd, 32) == 0) {
        mut->sm2_inv_ready = 1;
        bn_copy(out, &inv);
        rc = 0;
    } else {
        cl_secure_zero(mut->sm2_inv_1pd, sizeof(mut->sm2_inv_1pd));
        mut->sm2_inv_ready = 0;
    }
    cl_secure_zero(&sum, sizeof(sum));
    cl_secure_zero(&inv, sizeof(inv));
    key_comb_unlock();
    return rc;
}
