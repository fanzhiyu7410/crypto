/*
 * 256-bit ECC 紧凑域/点运算（P-256 / SM2）：
 *   - P-256 / SM2：各自的专用 Montgomery（n0=1，约化只用移位加减），
 *     x86 走 MULX/ADX，aarch64 走 asm，其余走可移植 C
 *   - 阶 n：通用 Montgomery；模逆统一用常数时间 safegcd（modinv64.c）
 *   - Jacobian 点约 96 字节，标量乘用指针交换，避免 Bn(~644B) 反复拷贝
 *   - 秘密标量（签名、密钥生成、密钥协商、加解密）：ct_scalar.inc.h，常数时间
 *   - 公开标量（验签）：G 用 8-bit 有符号窗直接下标表，Q 用 comb 或奇数窗
 */
#include "ecc/fe256.h"
#include "ecc/fe256_p256_mont.h"
#include "ecc/fe256_sm2_mont.h"
#include "ecc/fe256_x86.h"
#include "ecc/fe256_nistz.h"

#include "bignum/modinv64.h"
#include "bignum/mont_adx.h"
#include "bignum/mont_inline.h"
#include "common/ct.h"
#include "common/mem.h"
#include "ecc/ct_select.h"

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
    int kind; /* FK_*：域乘实现，建 ctx 时定一次 */
} FeCtx;

enum {
    FK_GENERIC = 0, /* 通用 CIOS（阶 n、无 __int128 的编译器） */
    FK_P256,
    FK_SM2,
    FK_P256_ADX,
    FK_SM2_ADX
};

#if defined(__SIZEOF_INT128__)
#define FE256_SPECIAL 1
#else
#define FE256_SPECIAL 0
#endif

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

/*
 * 秘密标量（私钥、nonce）用的固定基表：(2m+1)·2^(CTG_W·i)·G，取项时扫整行。
 * 上面的 w8 表按下标直接取，只给验签用，首次验签时才构建。
 */
#define CT_LIMBS 4
#define CTG_W 6
#define CTG_NWIN 43
#define CTV_NWIN 52
#define CTK_R 4
static Affine FE_ALIGN64 g_p256_ct[CTG_NWIN][1 << (CTG_W - 1)];
static atomic_int g_p256_ct_ready;
static Affine FE_ALIGN64 g_sm2_ct[CTG_NWIN][1 << (CTG_W - 1)];
static atomic_int g_sm2_ct_ready;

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
    bn_ct_normalize(r);
}

FE_ALWAYS_INLINE int fe_is_p256(const FeCtx *c)
{
    return c->kind == FK_P256 || c->kind == FK_P256_ADX;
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
    c->kind = FK_GENERIC;
#if FE256_SPECIAL
    if (curve->algorithm == AsymmetricECC256)
        c->kind = FK_P256;
    else if (curve->algorithm == AsymmetricSM2)
        c->kind = FK_SM2;
#if FE256_X86
    if (c->kind != FK_GENERIC && cl_mont_mul256_adx_available())
        c->kind = (c->kind == FK_P256) ? FK_P256_ADX : FK_SM2_ADX;
#endif
#endif
}

FE_ALWAYS_INLINE void fe_mul(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
    switch (c->kind) {
#if FE256_SPECIAL
#if FE256_X86
    case FK_P256_ADX:
        fe_p256_mul_adx(r->v, a->v, b->v);
        return;
    case FK_SM2_ADX:
        fe_sm2_mul_adx(r->v, a->v, b->v);
        return;
#endif
    case FK_P256:
        fe_p256_mul_mont(r->v, a->v, b->v);
        return;
    case FK_SM2:
        fe_sm2_mul(r->v, a->v, b->v);
        return;
#endif
    default:
        break;
    }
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
    switch (c->kind) {
#if FE256_SPECIAL
#if FE256_X86
    case FK_P256_ADX:
        fe_p256_sqr_adx(r->v, a->v);
        return;
    case FK_SM2_ADX:
        fe_sm2_sqr_adx(r->v, a->v);
        return;
#endif
    case FK_P256:
        fe_p256_sqr_mont(r->v, a->v);
        return;
    case FK_SM2:
        fe_sm2_sqr(r->v, a->v);
        return;
#endif
    default:
        fe_mul(r, a, a, c);
        return;
    }
}

/*
 * 点公式用它判断无穷远与 h = 0。对秘密标量这些情况只以可忽略的概率出现，
 * 所以结果视为公开（ctgrind 构建据此放行）。
 */
FE_ALWAYS_INLINE int fe_is_zero(const Fe *a)
{
    int z = (a->v[0] | a->v[1] | a->v[2] | a->v[3]) == 0;

    CL_CT_PUBLIC(&z, sizeof(z));
    return z;
}

/* 变时；只用于公开的点 */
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
    switch (c->kind) {
#if FE256_SPECIAL
#if FE256_X86
    case FK_P256:
    case FK_P256_ADX:
        fe_p256_add_x86(r->v, a->v, b->v);
        return;
    case FK_SM2:
    case FK_SM2_ADX:
        fe_sm2_add_x86(r->v, a->v, b->v);
        return;
#else
    case FK_P256:
        fe_p256_add(r->v, a->v, b->v);
        return;
    case FK_SM2:
        fe_sm2_add(r->v, a->v, b->v);
        return;
#endif
#endif
    default:
        break;
    }
    {
        /* 通用：掩码选择，不对秘密值分支（阶 n 运算会走到这里） */
        uint64_t t[4], d[4], carry = 0, borrow = 0, mask;
        int i;

        for (i = 0; i < 4; i++) {
            unsigned __int128 s = (unsigned __int128)a->v[i] + b->v[i] + carry;

            t[i] = (uint64_t)s;
            carry = (uint64_t)(s >> 64);
        }
        for (i = 0; i < 4; i++) {
            unsigned __int128 s =
                (unsigned __int128)t[i] - c->mod[i] - borrow;

            d[i] = (uint64_t)s;
            borrow = (uint64_t)(s >> 64) & 1u;
        }
        mask = cl_ct_mask(borrow & (carry ^ 1u)); /* 全 1：保留 t */
        for (i = 0; i < 4; i++)
            r->v[i] = (t[i] & mask) | (d[i] & ~mask);
    }
}

FE_ALWAYS_INLINE void fe_sub(Fe *r, const Fe *a, const Fe *b, const FeCtx *c)
{
    switch (c->kind) {
#if FE256_SPECIAL
#if FE256_X86
    case FK_P256:
    case FK_P256_ADX:
        fe_p256_sub_x86(r->v, a->v, b->v);
        return;
    case FK_SM2:
    case FK_SM2_ADX:
        fe_sm2_sub_x86(r->v, a->v, b->v);
        return;
#else
    case FK_P256:
        fe_p256_sub(r->v, a->v, b->v);
        return;
    case FK_SM2:
        fe_sm2_sub(r->v, a->v, b->v);
        return;
#endif
#endif
    default:
        break;
    }
    {
        uint64_t t[4], borrow = 0, carry = 0, mask;
        int i;

        for (i = 0; i < 4; i++) {
            unsigned __int128 s =
                (unsigned __int128)a->v[i] - b->v[i] - borrow;

            t[i] = (uint64_t)s;
            borrow = (uint64_t)(s >> 64) & 1u;
        }
        mask = cl_ct_mask(borrow);
        for (i = 0; i < 4; i++) {
            unsigned __int128 s =
                (unsigned __int128)t[i] + (c->mod[i] & mask) + carry;

            r->v[i] = (uint64_t)s;
            carry = (uint64_t)(s >> 64);
        }
    }
}

FE_ALWAYS_INLINE void fe_neg(Fe *r, const Fe *a, const FeCtx *c)
{
    Fe z;

    z.v[0] = z.v[1] = z.v[2] = z.v[3] = 0;
    fe_sub(r, &z, a, c);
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

/*
 * 点运算按域特化：kind 固定成编译期常量，域乘不再逐次判断分派，
 * 公式只写一遍。K_* 只填点公式用得到的字段（rr 不用）。
 */
#if defined(__GNUC__) || defined(__clang__)
#define FE_NOINLINE __attribute__((noinline))
#else
#define FE_NOINLINE
#endif

#if FE256_SPECIAL
#define FE_P256_CONST(k)                                                       \
    {{0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL, 0, 0xFFFFFFFF00000001ULL}, \
     {0, 0, 0, 0},                                                             \
     {1, 0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFEULL}, \
     1, 1, (k)}
#define FE_SM2_CONST(k)                                                        \
    {{0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFFULL,     \
      0xFFFFFFFEFFFFFFFFULL},                                                  \
     {0, 0, 0, 0},                                                             \
     {1, 0x00000000FFFFFFFFULL, 0, 0x0000000100000000ULL},                     \
     1, 1, (k)}
static const FeCtx K_P256 = FE_P256_CONST(FK_P256);
static const FeCtx K_SM2 = FE_SM2_CONST(FK_SM2);
#if FE256_X86
static const FeCtx K_P256_ADX = FE_P256_CONST(FK_P256_ADX);
static const FeCtx K_SM2_ADX = FE_SM2_CONST(FK_SM2_ADX);
#define FE_SPEC_X86(name, PARAMS, ARGS)                                        \
    static FE_NOINLINE void name##_p256_adx PARAMS                             \
    {                                                                          \
        name##_i ARGS(&K_P256_ADX);                                            \
    }                                                                          \
    static FE_NOINLINE void name##_sm2_adx PARAMS                              \
    {                                                                          \
        name##_i ARGS(&K_SM2_ADX);                                             \
    }
#define FE_CASE_X86(name, ARGS0)                                               \
    case FK_P256_ADX:                                                          \
        name##_p256_adx ARGS0;                                                 \
        return;                                                                \
    case FK_SM2_ADX:                                                           \
        name##_sm2_adx ARGS0;                                                  \
        return;
#else
#define FE_SPEC_X86(name, PARAMS, ARGS)
#define FE_CASE_X86(name, ARGS0)
#endif
#define FE_POINT_OP(name, PARAMS, PARAMS_C, ARGS, ARGS0)                       \
    static FE_NOINLINE void name##_p256 PARAMS { name##_i ARGS(&K_P256); }     \
    static FE_NOINLINE void name##_sm2 PARAMS { name##_i ARGS(&K_SM2); }       \
    FE_SPEC_X86(name, PARAMS, ARGS)                                            \
    static void name PARAMS_C                                                  \
    {                                                                          \
        switch (c->kind) {                                                     \
            FE_CASE_X86(name, ARGS0)                                           \
        case FK_P256:                                                          \
            name##_p256 ARGS0;                                                 \
            return;                                                            \
        case FK_SM2:                                                           \
            name##_sm2 ARGS0;                                                  \
            return;                                                            \
        default:                                                               \
            name##_i ARGS(c);                                                  \
        }                                                                      \
    }
#else
#define FE_POINT_OP(name, PARAMS, PARAMS_C, ARGS, ARGS0)                       \
    static void name PARAMS_C { name##_i ARGS(c); }
#endif

#define DBL_ARGS(K) (r, p, K)
#define ADD_ARGS(K) (r, p, q, K)
#define MIX_ARGS(K) (r, p, qx, qy, K)

FE_ALWAYS_INLINE void jac_dbl_i(Jac *r, const Jac *p, const FeCtx *c)
{
    Fe yy, zz, s, t, u, m, x3, y3, z3;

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

    /* dbl-2001-b（a = -3）：4S + 4M */
    fe_sqr(&zz, &p->z, c);
    fe_sqr(&yy, &p->y, c);
    fe_mul(&s, &p->x, &yy, c); /* beta = X·Y^2 */

    fe_add(&t, &p->x, &zz, c);
    fe_sub(&u, &p->x, &zz, c);
    fe_mul(&t, &t, &u, c);
    fe_add(&m, &t, &t, c);
    fe_add(&m, &m, &t, c); /* alpha = 3(X-Z^2)(X+Z^2) */

    fe_mul(&z3, &p->y, &p->z, c);
    fe_add(&z3, &z3, &z3, c);

    fe_add(&s, &s, &s, c);
    fe_add(&s, &s, &s, c); /* 4·beta */
    fe_sqr(&x3, &m, c);
    fe_sub(&x3, &x3, &s, c);
    fe_sub(&x3, &x3, &s, c);

    fe_add(&yy, &yy, &yy, c);
    fe_sqr(&yy, &yy, c);      /* 4·Y^4 */
    fe_add(&yy, &yy, &yy, c); /* 8·Y^4 */
    fe_sub(&t, &s, &x3, c);
    fe_mul(&y3, &m, &t, c);
    fe_sub(&y3, &y3, &yy, c);

    r->x = x3;
    r->y = y3;
    r->z = z3;
}

FE_POINT_OP(jac_dbl, (Jac *r, const Jac *p),
            (Jac *r, const Jac *p, const FeCtx *c), DBL_ARGS, (r, p))

FE_ALWAYS_INLINE void jac_add_i(Jac *r, const Jac *p, const Jac *q,
                                const FeCtx *c)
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

FE_POINT_OP(jac_add, (Jac *r, const Jac *p, const Jac *q),
            (Jac *r, const Jac *p, const Jac *q, const FeCtx *c), ADD_ARGS,
            (r, p, q))

#if FE256_NISTZ
/* nistz 的仿射加遇到 P = ±Q 会给出 Z = 0；只有 P = -Q 时那才是正确结果 */
static FE_NOINLINE void nistz_add_equal_x(Jac *r, const Jac *p, const Fe *qy,
                                          const FeCtx *c)
{
    Fe t, s2;

    fe_sqr(&t, &p->z, c);
    fe_mul(&t, &t, &p->z, c);
    fe_mul(&s2, qy, &t, c);
    if (fe_eq(&s2, p->y.v))
        jac_dbl(r, p, c);
    else
        jac_inf(r);
}
#endif

/* Q 为仿射（Z = R = Mont(1)）时的混合加点；r 不能与 p 相同。 */
FE_ALWAYS_INLINE void jac_add_mixed_xy_i(Jac *r, const Jac *p, const Fe *qx,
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
        if (fe_is_zero(&r->z))
            nistz_add_equal_x(r, p, qy, c);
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

FE_POINT_OP(jac_add_mixed_xy,
            (Jac *r, const Jac *p, const Fe *qx, const Fe *qy),
            (Jac *r, const Jac *p, const Fe *qx, const Fe *qy, const FeCtx *c),
            MIX_ARGS, (r, p, qx, qy))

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

/*
 * r = a^{-1}（输入输出都在 Montgomery 域），a = 0 时得 0。
 * safegcd 给出 (aR)^{-1} = a^{-1}R^{-1}，再乘 R^3 回到 a^{-1}R。
 */
static void fe_inv(Fe *r, const Fe *a, const FeCtx *c)
{
    Fe r3, t;

    fe_sqr(&r3, (const Fe *)c->rr, c); /* R^2·R^2/R = R^3 */
    cl_modinv64(t.v, a->v, c->mod, 4);
    fe_mul(r, &t, &r3, c);
    cl_secure_zero(&t, sizeof(t));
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
    Fe x, y;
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
    out->z = *(const Fe *)c->one;
    return 0;
}

/* y^2 == x^3 - 3x + b？返回 1 在曲线上，0 不在，-1 不支持该曲线 */
int fe256_on_curve(const Bn *x, const Bn *y, const EccCurve *curve)
{
    FeCtx ctx;
    Fe xm, ym, bm, t, u;

    if (!fe256_curve_ok(curve) || !curve->a_is_minus3)
        return -1;
    if (bn_cmp(x, &curve->p) >= 0 || bn_cmp(y, &curve->p) >= 0)
        return 0;
    ctx_from_curve(&ctx, curve);
    fe_from_bn(&t, x);
    fe_to_mont(&xm, &t, &ctx);
    fe_from_bn(&t, y);
    fe_to_mont(&ym, &t, &ctx);
    fe_from_bn(&t, &curve->b);
    fe_to_mont(&bm, &t, &ctx);

    fe_sqr(&t, &xm, &ctx);
    fe_mul(&t, &t, &xm, &ctx);
    fe_add(&u, &xm, &xm, &ctx);
    fe_add(&u, &u, &xm, &ctx);
    fe_sub(&t, &t, &u, &ctx);
    fe_add(&t, &t, &bm, &ctx);
    fe_sqr(&u, &ym, &ctx);
    return fe_eq(&t, u.v);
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

/* 验签用的 w8 表 */
static int build_g_var(const EccCurve *curve)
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
            fe_neg(&y, &pt->y, c);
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
            jac_add_mixed_xy(nxt, cur, &pt->x, py, c);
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
            jac_add_mixed_xy(nxt, cur, &carry->x, &carry->y, c);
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
    free(key->fe_ct_tab); /* 只含公钥的倍点 */
    key->fe_ct_tab = NULL;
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

#include "ecc/ct_scalar.inc.h"

static int build_g_ct(const EccCurve *curve, Affine *tab, atomic_int *ready)
{
    FeCtx ctx;
    EccPoint g_aff;
    Jac g;
    int rc = 0;

    if (atomic_load_explicit(ready, memory_order_acquire))
        return 0;
    key_comb_lock();
    if (!atomic_load_explicit(ready, memory_order_relaxed)) {
        ctx_from_curve(&ctx, curve);
        bn_copy(&g_aff.x, &curve->gx);
        bn_copy(&g_aff.y, &curve->gy);
        bn_set_u32(&g_aff.z, 1);
        if (load_affine_mont(&g, &g_aff, curve, &ctx) != 0 ||
            ct_build(tab, &g, CTG_W, CTG_NWIN, 1, &ctx) != 0)
            rc = -1;
        if (rc == 0)
            atomic_store_explicit(ready, 1, memory_order_release);
    }
    key_comb_unlock();
    return rc;
}

static const Affine *g_ct_table(const EccCurve *curve)
{
    Affine *tab;
    atomic_int *ready;

    if (!fe256_curve_ok(curve) || !curve->a_is_minus3)
        return NULL;
    if (curve->algorithm == AsymmetricECC256) {
        tab = &g_p256_ct[0][0];
        ready = &g_p256_ct_ready;
    } else if (curve->algorithm == AsymmetricSM2) {
        tab = &g_sm2_ct[0][0];
        ready = &g_sm2_ct_ready;
    } else {
        return NULL;
    }
    return build_g_ct(curve, tab, ready) == 0 ? tab : NULL;
}

int fe256_build_g_window(const EccCurve *curve)
{
    return g_ct_table(curve) != NULL ? 0 : -1;
}

/* k·G，k 为私钥或 nonce */
static int point_mul_g_jac(Jac *acc, const Bn *k, const EccCurve *curve,
                           FeCtx *ctx)
{
    const Affine *tab = g_ct_table(curve);

    if (tab == NULL)
        return CryptoErrInternal;
    ctx_from_curve(ctx, curve);
    return ct_mul(acc, k, tab, CTG_W, CTG_NWIN, 1, curve, ctx);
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
    cl_secure_zero(&acc, sizeof(acc)); /* Z 坐标会泄露标量信息 */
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
    cl_secure_zero(&acc, sizeof(acc)); /* Z 坐标会泄露标量信息 */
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
    if (ct_mul_once(&acc, k, p, curve, &ctx) != CryptoOK)
        return CryptoErrInternal;
    if (jac_to_affine_bn(&x, &y, &acc, &ctx) != 0)
        return CryptoErrInternal;
    bn_copy(&r->x, &x);
    bn_copy(&r->y, &y);
    bn_set_u32(&r->z, 1);
    cl_secure_zero(&acc, sizeof(acc)); /* Z 坐标会泄露标量信息 */
    return CryptoOK;
}

static int point_mul_x_cached(Bn *x_out, const Bn *k, const EccPoint *p,
                              const EccKey *peer, const EccCurve *curve)
{
    FeCtx ctx;
    Jac acc;
    int rc;

    if (!fe256_curve_ok(curve) || x_out == NULL)
        return CryptoErrInternal;
    if (bn_is_zero(k) || ecc_point_is_infinity(p))
        return CryptoErrKey;

    ctx_from_curve(&ctx, curve);
    rc = peer != NULL ? ct_mul_key(&acc, k, peer, curve, &ctx)
                      : ct_mul_once(&acc, k, p, curve, &ctx);
    if (rc != CryptoOK)
        return CryptoErrInternal;
    if (jac_is_inf(&acc))
        return CryptoErrKey;
    if (jac_to_affine_x_bn(x_out, &acc, &ctx) != 0)
        return CryptoErrInternal;
    cl_secure_zero(&acc, sizeof(acc)); /* Z 坐标会泄露标量信息 */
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

    if (build_g_var(curve) != 0)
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
 * 长期公钥：已有缓存表直接用，没有就建一次。
 * 临时公钥：第一次只建一行 16 项的一次性表；同一把密钥再次作为临时基点时
 * 才建缓存表，之后不再重建。
 */
static int kap_mul_base(Jac *out, const Bn *k, const EccKey *peer, int ephemeral,
                        const EccCurve *curve, FeCtx *ctx)
{
    int once = 0;

    if (bn_is_zero(k)) {
        jac_inf(out);
        return 0;
    }
    if (ephemeral) {
        key_comb_lock();
        if (peer->fe_ct_tab == NULL && !peer->fe_var_seen) {
            ((EccKey *)peer)->fe_var_seen = 1;
            once = 1;
        }
        key_comb_unlock();
    }
    if (once)
        return ct_mul_once(out, k, &peer->pub, curve, ctx);
    return ct_mul_key(out, k, peer, curve, ctx);
}

/*
 * SM2 KAP 热路径：shared = [t]PB + [t·x̄B]RB。
 * 长期点走缓存表（复用则不重建）；临时点首次走一次性表。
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
    c->kind = FK_GENERIC;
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
    cl_modinv64(an.v, an.v, ctx.mod, 4);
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
    FeCtx ctx;
    Fe am, bm;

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
    ctx_from_order(&ctx, curve);
    fe_from_bn(&am, a);
    fe_from_bn(&bm, b);
    fe_to_mont(&am, &am, &ctx);
    fe_mul(&am, &am, &bm, &ctx); /* aR·b/R = ab */
    fe_to_bn(r, &am);
    cl_secure_zero(&am, sizeof(am));
    cl_secure_zero(&bm, sizeof(bm));
    return 0;
}

int fe256_order_add(Bn *r, const Bn *a, const Bn *b, const EccCurve *curve)
{
    if (r == NULL || a == NULL || b == NULL || !fe256_curve_ok(curve))
        return -1;
    bn_ct_add_mod(r, a, b, &curve->n); /* 要求 a, b < n */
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
    bn_set_u32(&inv, 1);
    bn_ct_add_mod(&sum, &key->d, &inv, &key->curve->n);
    if (!bn_is_zero(&sum) &&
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
