/*
 * 常数时间模逆：Bernstein–Yang "Fast constant-time gcd computation and
 * modular inversion"（eprint 2019/266）的 half-delta 变体。
 *
 * f、g、d、e 用带符号 62-bit 肢表示。每批在低 64 位上做 59 个 divstep，
 * 得到 2x2 转移矩阵（按 2^62 缩放），再整体作用到 (f,g) 与 (d,e)。
 *
 * 所需步数（half-delta，输入 < 2^b）：floor((45907 b + 26313) / 19929)
 *   b=256 → 591 的保守界，已知对 256 位 590 步足够 → 10 批
 *   b=384 → 885 步 → 15 批正好 885，取 16 批
 *   b=521 → 1201 步 → 21 批
 */
#include "bignum/modinv64.h"

#if CL_HAVE_MODINV64

#include "common/mem.h"

#include <string.h>

#define M62 (UINT64_MAX >> 2)
#define MAXL 9

typedef __int128 i128;

typedef struct {
    int64_t u, v, q, r;
} Trans;

#define INLINE static inline __attribute__((always_inline))

INLINE void to62(int64_t *r, const uint64_t *a, int nw, int nl)
{
    int i;

    for (i = 0; i < nl; i++) {
        int bit = 62 * i;
        int w = bit >> 6, s = bit & 63;
        uint64_t x = (w < nw) ? a[w] >> s : 0;

        if (s != 0 && w + 1 < nw)
            x |= a[w + 1] << (64 - s);
        r[i] = (int64_t)(x & M62);
    }
}

INLINE void from62(uint64_t *r, const int64_t *a, int nw, int nl)
{
    int i;

    for (i = 0; i < nw; i++) {
        int bit = 64 * i;
        int l = bit / 62, s = bit % 62;
        uint64_t x = (uint64_t)a[l] >> s;

        if (l + 1 < nl)
            x |= (uint64_t)a[l + 1] << (62 - s);
        if (124 - s < 64 && l + 2 < nl)
            x |= (uint64_t)a[l + 2] << (124 - s);
        r[i] = x;
    }
}

INLINE int64_t divsteps_59(int64_t zeta, uint64_t f, uint64_t g, Trans *t)
{
    uint64_t u = 8, v = 0, q = 0, r = 8;
    int i;

    for (i = 3; i < 62; i++) {
        uint64_t c1 = (uint64_t)(zeta >> 63);
        uint64_t c2 = (uint64_t)0 - (g & 1u);
        uint64_t x = (f ^ c1) - c1;
        uint64_t y = (u ^ c1) - c1;
        uint64_t z = (v ^ c1) - c1;

#if defined(__GNUC__)
        /* 阻止编译器把掩码还原成条件跳转 */
        __asm__("" : "+r"(c2));
#endif
        g += x & c2;
        q += y & c2;
        r += z & c2;
        c1 &= c2;
        zeta = (int64_t)(((uint64_t)zeta ^ c1) - 1u);
        f += g & c1;
        u += q & c1;
        v += r & c1;
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;
    return zeta;
}

INLINE void update_fg(int64_t *f, int64_t *g, const Trans *t, int nl)
{
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    i128 cf, cg;
    int i;

    cf = (i128)u * f[0] + (i128)v * g[0];
    cg = (i128)q * f[0] + (i128)r * g[0];
    cf >>= 62;
    cg >>= 62;
    for (i = 1; i < nl; i++) {
        int64_t fi = f[i], gi = g[i];

        cf += (i128)u * fi + (i128)v * gi;
        cg += (i128)q * fi + (i128)r * gi;
        f[i - 1] = (int64_t)((uint64_t)cf & M62);
        g[i - 1] = (int64_t)((uint64_t)cg & M62);
        cf >>= 62;
        cg >>= 62;
    }
    f[nl - 1] = (int64_t)cf;
    g[nl - 1] = (int64_t)cg;
}

INLINE void update_de(int64_t *d, int64_t *e, const Trans *t,
                      const int64_t *m, uint64_t minv, int nl)
{
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    int64_t sd = d[nl - 1] >> 63, se = e[nl - 1] >> 63;
    int64_t md = (u & sd) + (v & se);
    int64_t me = (q & sd) + (r & se);
    i128 cd, ce;
    int i;

    cd = (i128)u * d[0] + (i128)v * e[0];
    ce = (i128)q * d[0] + (i128)r * e[0];
    md -= (int64_t)((minv * (uint64_t)cd + (uint64_t)md) & M62);
    me -= (int64_t)((minv * (uint64_t)ce + (uint64_t)me) & M62);
    cd += (i128)m[0] * md;
    ce += (i128)m[0] * me;
    cd >>= 62;
    ce >>= 62;
    for (i = 1; i < nl; i++) {
        int64_t di = d[i], ei = e[i];

        cd += (i128)u * di + (i128)v * ei;
        ce += (i128)q * di + (i128)r * ei;
        cd += (i128)m[i] * md;
        ce += (i128)m[i] * me;
        d[i - 1] = (int64_t)((uint64_t)cd & M62);
        e[i - 1] = (int64_t)((uint64_t)ce & M62);
        cd >>= 62;
        ce >>= 62;
    }
    d[nl - 1] = (int64_t)cd;
    e[nl - 1] = (int64_t)ce;
}

INLINE void carry62(int64_t *r, int nl)
{
    int i;

    for (i = 0; i + 1 < nl; i++) {
        r[i + 1] += r[i] >> 62;
        r[i] &= (int64_t)M62;
    }
}

/* d ∈ (-2m, m)；按 f 的符号取反并规约到 [0, m)。 */
INLINE void normalize(int64_t *r, int64_t sign, const int64_t *m, int nl)
{
    int64_t add = r[nl - 1] >> 63, neg = sign >> 63;
    int i;

    for (i = 0; i < nl; i++)
        r[i] = ((r[i] + (m[i] & add)) ^ neg) - neg;
    carry62(r, nl);
    add = r[nl - 1] >> 63;
    for (i = 0; i < nl; i++)
        r[i] += m[i] & add;
    carry62(r, nl);
}

INLINE int modinv(uint64_t *out, const uint64_t *a, const uint64_t *mod,
                  int nw, int nl, int batches)
{
    int64_t f[MAXL], g[MAXL], d[MAXL], e[MAXL], m[MAXL];
    int64_t zeta = -1;
    uint64_t minv, plus, minus;
    Trans t;
    int i;

    to62(m, mod, nw, nl);
    to62(g, a, nw, nl);
    memcpy(f, m, sizeof(m[0]) * (size_t)nl);
    memset(d, 0, sizeof(d));
    memset(e, 0, sizeof(e));
    e[0] = 1;

    /* m^{-1} mod 2^64（牛顿迭代，初值 3 位正确）；update_de 只取低 62 位 */
    minv = mod[0];
    for (i = 0; i < 5; i++)
        minv *= 2u - mod[0] * minv;

    for (i = 0; i < batches; i++) {
        /* 低 64 位足够决定 59 步：肢 0 的 62 位 + 肢 1 的低 2 位 */
        zeta = divsteps_59(zeta, (uint64_t)f[0] | ((uint64_t)f[1] << 62),
                           (uint64_t)g[0] | ((uint64_t)g[1] << 62), &t);
        update_de(d, e, &t, m, minv, nl);
        update_fg(f, g, &t, nl);
    }
    /* 收敛后 g = 0，f = ±gcd(a, m)；|f| = 1 才可逆 */
    plus = (uint64_t)f[0] ^ 1u;
    minus = (uint64_t)f[0] ^ M62;
    for (i = 1; i < nl; i++) {
        plus |= (uint64_t)f[i];
        minus |= (uint64_t)f[i] ^ ((i + 1 < nl) ? M62 : ~(uint64_t)0);
    }
    normalize(d, f[nl - 1], m, nl);
    from62(out, d, nw, nl);

    cl_secure_zero(f, sizeof(f));
    cl_secure_zero(g, sizeof(g));
    cl_secure_zero(d, sizeof(d));
    cl_secure_zero(e, sizeof(e));
    cl_secure_zero(&t, sizeof(t));
    return (plus == 0 || minus == 0) ? 0 : -1;
}

int cl_modinv64(uint64_t *r, const uint64_t *a, const uint64_t *m, int nw)
{
    /* 三种规模各自特化，循环上界是编译期常量 */
    if (nw == 4)
        return modinv(r, a, m, 4, 5, 10);
    if (nw == 6)
        return modinv(r, a, m, 6, 7, 16);
    if (nw == 9)
        return modinv(r, a, m, 9, 9, 21);
    return -1;
}

#endif /* CL_HAVE_MODINV64 */
