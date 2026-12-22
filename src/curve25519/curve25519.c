/*
 * Curve25519 / Ed25519 / X25519
 * 域运算：5×51-bit limbs（fe51）；点公式见 Hisil 等 2008，标量约简源自 TweetNaCl（公有领域）。
 * 规范: RFC 7748 (X25519), RFC 8032 (Ed25519)。
 */
#include "curve25519/curve25519.h"
#include "curve25519/x25519_fe64.h"

#include "common/mem.h"
#include "common/once.h"
#include "digest/digest_internal.h"

#include <string.h>

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
typedef struct {
    uint64_t lo;
    uint64_t hi;
} u128;
static u128 mul64(uint64_t a, uint64_t b)
{
    u128 r;
    r.lo = _umul128(a, b, &r.hi);
    return r;
}
static u128 add128(u128 a, u128 b)
{
    u128 r;
    unsigned char c = _addcarry_u64(0, a.lo, b.lo, &r.lo);
    _addcarry_u64(c, a.hi, b.hi, &r.hi);
    return r;
}
static u128 shr128(u128 a, unsigned s)
{
    u128 r;
    r.lo = (a.lo >> s) | (a.hi << (64 - s));
    r.hi = a.hi >> s;
    return r;
}
#define U128_LO(x) ((x).lo)
#define U128_HI(x) ((x).hi)
#define U128_FROM64(x) ((u128){(x), 0})
#else
typedef unsigned __int128 u128;
static u128 mul64(uint64_t a, uint64_t b)
{
    return (u128)a * b;
}
static u128 add128(u128 a, u128 b)
{
    return a + b;
}
#define U128_LO(x) ((uint64_t)(x))
#define U128_HI(x) ((uint64_t)((x) >> 64))
#define U128_FROM64(x) ((u128)(x))
#endif

/* fe51: h = Σ h[i]·2^(51·i), 每肢约 51 bit */
typedef uint64_t gf[5];

#define FE_MASK ((uint64_t)0x7ffffffffffffULL)

static const gf gf0;
static const gf gf1 = { 1, 0, 0, 0, 0 };
static const gf gf121665 = { 121665, 0, 0, 0, 0 };

/* L = 2^252 + 27742317777372353535851937790883648493 */
static const uint8_t L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static uint64_t load_le64(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) | ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static void fe_frombytes(gf h, const uint8_t s[32])
{
    uint64_t t0 = load_le64(s);
    uint64_t t1 = load_le64(s + 8);
    uint64_t t2 = load_le64(s + 16);
    uint64_t t3 = load_le64(s + 24);

    h[0] = t0 & FE_MASK;
    h[1] = ((t0 >> 51) | (t1 << 13)) & FE_MASK;
    h[2] = ((t1 >> 38) | (t2 << 26)) & FE_MASK;
    h[3] = ((t2 >> 25) | (t3 << 39)) & FE_MASK;
    h[4] = (t3 >> 12) & FE_MASK;
}

static void fe_carry(gf h)
{
    uint64_t c;

    c = h[0] >> 51;
    h[0] &= FE_MASK;
    h[1] += c;
    c = h[1] >> 51;
    h[1] &= FE_MASK;
    h[2] += c;
    c = h[2] >> 51;
    h[2] &= FE_MASK;
    h[3] += c;
    c = h[3] >> 51;
    h[3] &= FE_MASK;
    h[4] += c;
    c = h[4] >> 51;
    h[4] &= FE_MASK;
    h[0] += c * 19;
    c = h[0] >> 51;
    h[0] &= FE_MASK;
    h[1] += c;
}

static void fe_tobytes(uint8_t s[32], const gf h)
{
    gf t;
    uint64_t c;
    int i;

    for (i = 0; i < 5; i++)
        t[i] = h[i];
    fe_carry(t);
    fe_carry(t);

    /* 条件减 p = 2^255-19 */
    c = (t[0] + 19) >> 51;
    c = (t[1] + c) >> 51;
    c = (t[2] + c) >> 51;
    c = (t[3] + c) >> 51;
    c = (t[4] + c) >> 51;
    t[0] += 19 * c;
    for (i = 0; i < 4; i++) {
        c = t[i] >> 51;
        t[i] &= FE_MASK;
        t[i + 1] += c;
    }
    t[4] &= FE_MASK;

    s[0] = (uint8_t)t[0];
    s[1] = (uint8_t)(t[0] >> 8);
    s[2] = (uint8_t)(t[0] >> 16);
    s[3] = (uint8_t)(t[0] >> 24);
    s[4] = (uint8_t)(t[0] >> 32);
    s[5] = (uint8_t)(t[0] >> 40);
    s[6] = (uint8_t)((t[0] >> 48) | (t[1] << 3));
    s[7] = (uint8_t)(t[1] >> 5);
    s[8] = (uint8_t)(t[1] >> 13);
    s[9] = (uint8_t)(t[1] >> 21);
    s[10] = (uint8_t)(t[1] >> 29);
    s[11] = (uint8_t)(t[1] >> 37);
    s[12] = (uint8_t)((t[1] >> 45) | (t[2] << 6));
    s[13] = (uint8_t)(t[2] >> 2);
    s[14] = (uint8_t)(t[2] >> 10);
    s[15] = (uint8_t)(t[2] >> 18);
    s[16] = (uint8_t)(t[2] >> 26);
    s[17] = (uint8_t)(t[2] >> 34);
    s[18] = (uint8_t)(t[2] >> 42);
    s[19] = (uint8_t)((t[2] >> 50) | (t[3] << 1));
    s[20] = (uint8_t)(t[3] >> 7);
    s[21] = (uint8_t)(t[3] >> 15);
    s[22] = (uint8_t)(t[3] >> 23);
    s[23] = (uint8_t)(t[3] >> 31);
    s[24] = (uint8_t)(t[3] >> 39);
    s[25] = (uint8_t)((t[3] >> 47) | (t[4] << 4));
    s[26] = (uint8_t)(t[4] >> 4);
    s[27] = (uint8_t)(t[4] >> 12);
    s[28] = (uint8_t)(t[4] >> 20);
    s[29] = (uint8_t)(t[4] >> 28);
    s[30] = (uint8_t)(t[4] >> 36);
    s[31] = (uint8_t)(t[4] >> 44);
}

/* 曲线常量（TweetNaCl 肢展开为字节后 fe_frombytes） */
static gf D, D2, X, Y, I;
static ClOnce g_fe_const_once;

static void fe_const_init(void)
{
    static const uint8_t d_b[32] = {
        0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41,
        0x41, 0x4d, 0x0a, 0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40,
        0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52};
    static const uint8_t d2_b[32] = {
        0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83,
        0x82, 0x9a, 0x14, 0xe0, 0x00, 0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80,
        0x8e, 0x19, 0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24};
    static const uint8_t x_b[32] = {
        0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25,
        0x95, 0x60, 0xc7, 0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2,
        0xa4, 0xc0, 0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21};
    static const uint8_t y_b[32] = {
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66};
    static const uint8_t i_b[32] = {
        0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f,
        0xad, 0x06, 0x18, 0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00,
        0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b};

    if (!cl_once_begin(&g_fe_const_once))
        return;
    fe_frombytes(D, d_b);
    fe_frombytes(D2, d2_b);
    fe_frombytes(X, x_b);
    fe_frombytes(Y, y_b);
    fe_frombytes(I, i_b);
    cl_once_end(&g_fe_const_once, 1);
}

static void sha512(const uint8_t *in, size_t in_len, uint8_t out[64])
{
    DigestCtx ctx;
    const DigestSpec *spec = digest_spec_for(DigestSHA512);

    spec->init(&ctx);
    if (in != NULL && in_len > 0)
        spec->update(&ctx, in, in_len);
    spec->final(&ctx, out);
}

static void sha512_2(const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen, uint8_t out[64])
{
    DigestCtx ctx;
    const DigestSpec *spec = digest_spec_for(DigestSHA512);

    spec->init(&ctx);
    if (a != NULL && alen > 0)
        spec->update(&ctx, a, alen);
    if (b != NULL && blen > 0)
        spec->update(&ctx, b, blen);
    spec->final(&ctx, out);
}

static void sha512_3(const uint8_t *a, size_t alen,
                     const uint8_t *b, size_t blen,
                     const uint8_t *c, size_t clen, uint8_t out[64])
{
    DigestCtx ctx;
    const DigestSpec *spec = digest_spec_for(DigestSHA512);

    spec->init(&ctx);
    if (a != NULL && alen > 0)
        spec->update(&ctx, a, alen);
    if (b != NULL && blen > 0)
        spec->update(&ctx, b, blen);
    if (c != NULL && clen > 0)
        spec->update(&ctx, c, clen);
    spec->final(&ctx, out);
}

static void sel25519(gf p, gf q, int b)
{
    uint64_t c = (uint64_t)(-(int64_t)b);
    int i;

    for (i = 0; i < 5; i++) {
        uint64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const gf n)
{
    fe_tobytes(o, n);
}

static int neq25519(const gf a, const gf b)
{
    uint8_t c[32], d[32];
    int i;
    uint8_t diff = 0;

    pack25519(c, a);
    pack25519(d, b);
    for (i = 0; i < 32; i++)
        diff |= c[i] ^ d[i];
    return diff != 0;
}

static uint8_t par25519(const gf a)
{
    uint8_t d[32];

    pack25519(d, a);
    return d[0] & 1;
}

static void unpack25519(gf o, const uint8_t *n)
{
    fe_frombytes(o, n);
}

static void set25519(gf r, const gf a)
{
    r[0] = a[0];
    r[1] = a[1];
    r[2] = a[2];
    r[3] = a[3];
    r[4] = a[4];
}

static void A(gf o, const gf a, const gf b)
{
    o[0] = a[0] + b[0];
    o[1] = a[1] + b[1];
    o[2] = a[2] + b[2];
    o[3] = a[3] + b[3];
    o[4] = a[4] + b[4];
}

static void Z(gf o, const gf a, const gf b)
{
    /* 加足够大的 2p 倍数避免下溢，再 carry */
    o[0] = a[0] + 0xfffffffffffdaULL - b[0];
    o[1] = a[1] + 0xffffffffffffeULL - b[1];
    o[2] = a[2] + 0xffffffffffffeULL - b[2];
    o[3] = a[3] + 0xffffffffffffeULL - b[3];
    o[4] = a[4] + 0xffffffffffffeULL - b[4];
    fe_carry(o);
}

/*
 * 惰性减法（不 carry）。乘/平方的输出肢 < 2^51+2^13，记为“已约”。
 * sub2：b 须已约；sub4：b < 2^53-76。结果 < a + 2^52 / 2^53，
 * 只要不超过 2^54 就可直接作 M/S 的输入。
 */
static void sub2(gf o, const gf a, const gf b)
{
    o[0] = a[0] + 0xfffffffffffdaULL - b[0];
    o[1] = a[1] + 0xffffffffffffeULL - b[1];
    o[2] = a[2] + 0xffffffffffffeULL - b[2];
    o[3] = a[3] + 0xffffffffffffeULL - b[3];
    o[4] = a[4] + 0xffffffffffffeULL - b[4];
}

static void sub4(gf o, const gf a, const gf b)
{
    o[0] = a[0] + 0x1fffffffffffb4ULL - b[0];
    o[1] = a[1] + 0x1ffffffffffffcULL - b[1];
    o[2] = a[2] + 0x1ffffffffffffcULL - b[2];
    o[3] = a[3] + 0x1ffffffffffffcULL - b[3];
    o[4] = a[4] + 0x1ffffffffffffcULL - b[4];
}

static void M(gf o, const gf a, const gf b)
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3], b4 = b[4];
    uint64_t a1_19 = a1 * 19, a2_19 = a2 * 19, a3_19 = a3 * 19, a4_19 = a4 * 19;
    u128 c0, c1, c2, c3, c4;
    uint64_t t0, t1, t2, t3, t4;
    uint64_t carry;

    c0 = add128(add128(add128(add128(mul64(a0, b0), mul64(a1_19, b4)),
                              mul64(a2_19, b3)),
                       mul64(a3_19, b2)),
                mul64(a4_19, b1));
    c1 = add128(add128(add128(add128(mul64(a0, b1), mul64(a1, b0)),
                              mul64(a2_19, b4)),
                       mul64(a3_19, b3)),
                mul64(a4_19, b2));
    c2 = add128(add128(add128(add128(mul64(a0, b2), mul64(a1, b1)),
                              mul64(a2, b0)),
                       mul64(a3_19, b4)),
                mul64(a4_19, b3));
    c3 = add128(add128(add128(add128(mul64(a0, b3), mul64(a1, b2)),
                              mul64(a2, b1)),
                       mul64(a3, b0)),
                mul64(a4_19, b4));
    c4 = add128(add128(add128(add128(mul64(a0, b4), mul64(a1, b3)),
                              mul64(a2, b2)),
                       mul64(a3, b1)),
                mul64(a4, b0));

    t0 = U128_LO(c0) & FE_MASK;
    carry = (U128_LO(c0) >> 51) | (U128_HI(c0) << 13);
    c1 = add128(c1, U128_FROM64(carry));
    t1 = U128_LO(c1) & FE_MASK;
    carry = (U128_LO(c1) >> 51) | (U128_HI(c1) << 13);
    c2 = add128(c2, U128_FROM64(carry));
    t2 = U128_LO(c2) & FE_MASK;
    carry = (U128_LO(c2) >> 51) | (U128_HI(c2) << 13);
    c3 = add128(c3, U128_FROM64(carry));
    t3 = U128_LO(c3) & FE_MASK;
    carry = (U128_LO(c3) >> 51) | (U128_HI(c3) << 13);
    c4 = add128(c4, U128_FROM64(carry));
    t4 = U128_LO(c4) & FE_MASK;
    carry = (U128_LO(c4) >> 51) | (U128_HI(c4) << 13);
    t0 += carry * 19;
    carry = t0 >> 51;
    t0 &= FE_MASK;
    t1 += carry;

    o[0] = t0;
    o[1] = t1;
    o[2] = t2;
    o[3] = t3;
    o[4] = t4;
}

static void S(gf o, const gf a)
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    uint64_t d0 = a0 * 2, d1 = a1 * 2, d2 = a2 * 2;
    uint64_t a4_19 = a4 * 19;
    u128 c0, c1, c2, c3, c4;
    uint64_t t0, t1, t2, t3, t4;
    uint64_t carry;

    /* (a0..a4)^2 with 19-reduction folded into high limbs */
    c0 = add128(mul64(a0, a0), mul64(d1, a4_19));
    c0 = add128(c0, mul64(d2, a3 * 19));

    c1 = add128(mul64(d0, a1), mul64(d2, a4_19));
    c1 = add128(c1, mul64(a3, a3 * 19));

    c2 = add128(mul64(d0, a2), mul64(a1, a1));
    c2 = add128(c2, mul64(a3 * 2, a4_19));

    c3 = add128(mul64(d0, a3), mul64(d1, a2));
    c3 = add128(c3, mul64(a4, a4_19));

    c4 = add128(mul64(d0, a4), mul64(d1, a3));
    c4 = add128(c4, mul64(a2, a2));

    t0 = U128_LO(c0) & FE_MASK;
    carry = (U128_LO(c0) >> 51) | (U128_HI(c0) << 13);
    c1 = add128(c1, U128_FROM64(carry));
    t1 = U128_LO(c1) & FE_MASK;
    carry = (U128_LO(c1) >> 51) | (U128_HI(c1) << 13);
    c2 = add128(c2, U128_FROM64(carry));
    t2 = U128_LO(c2) & FE_MASK;
    carry = (U128_LO(c2) >> 51) | (U128_HI(c2) << 13);
    c3 = add128(c3, U128_FROM64(carry));
    t3 = U128_LO(c3) & FE_MASK;
    carry = (U128_LO(c3) >> 51) | (U128_HI(c3) << 13);
    c4 = add128(c4, U128_FROM64(carry));
    t4 = U128_LO(c4) & FE_MASK;
    carry = (U128_LO(c4) >> 51) | (U128_HI(c4) << 13);
    t0 += carry * 19;
    carry = t0 >> 51;
    t0 &= FE_MASK;
    t1 += carry;

    o[0] = t0;
    o[1] = t1;
    o[2] = t2;
    o[3] = t3;
    o[4] = t4;
}

/* n 次平方。n >= 1；r 与 a 可以是同一元素。 */
static void fe_sqn(gf r, const gf a, int n)
{
    S(r, a);
    while (--n > 0)
        S(r, r);
}

/* o = z^(2^250-1)，z11 = z^11；求逆与开方共用的加法链前段 */
static void pow_250_1(gf o, gf z11, const gf z)
{
    gf b, c, t;

    S(z11, z);         /* 2^1 */
    fe_sqn(t, z11, 2); /* 2^3 */
    M(b, t, z);        /* 2^3 + 2^0 */
    M(z11, b, z11);    /* 11 */
    S(t, z11);
    M(b, t, b);        /* 2^5 - 1 */
    fe_sqn(t, b, 5);
    M(b, t, b);        /* 2^10 - 1 */
    fe_sqn(t, b, 10);
    M(c, t, b);        /* 2^20 - 1 */
    fe_sqn(t, c, 20);
    M(t, t, c);        /* 2^40 - 1 */
    fe_sqn(t, t, 10);
    M(b, t, b);        /* 2^50 - 1 */
    fe_sqn(t, b, 50);
    M(c, t, b);        /* 2^100 - 1 */
    fe_sqn(t, c, 100);
    M(t, t, c);        /* 2^200 - 1 */
    fe_sqn(t, t, 50);
    M(o, t, b);        /* 2^250 - 1 */
}

/* z^(p-2) = z^(2^255-21)：254 次平方 + 11 次乘法 */
static void inv25519(gf o, const gf i)
{
    gf a, t;

    pow_250_1(t, a, i);
    fe_sqn(t, t, 5);
    M(o, t, a);
}

/* z^((p-5)/8) = z^(2^252-3) */
static void pow2523(gf o, const gf i)
{
    gf a, t;

    pow_250_1(t, a, i);
    fe_sqn(t, t, 2);
    M(o, t, i);
}

/*
 * 点表示（Hisil 等 / ref10 命名）：
 *   Ge      扩展坐标 (X:Y:Z:T)，xy = T/Z
 *   GeP1    完成坐标 ((X:Z),(Y:T))，每步加/倍的直接输出
 *   GeCach  (Y+X, Y-X, Z, 2dT)，  通用加法的第二操作数
 *   GeNiels (y+x, y-x, 2dxy)，    Z=1 的预计算点
 * 倍点 4S+3M（下一步仍是倍点时不算 T），混合加 7M，通用加 8M。
 */
typedef struct {
    gf x;
    gf y;
    gf z;
    gf t;
} Ge;

typedef struct {
    gf x, y, z, t;
} GeP1;

typedef struct {
    gf ypx, ymx, z, t2d;
} GeCach;

typedef struct {
    gf ypx, ymx, xy2d;
} GeNiels;

static void ge_set0(Ge *p)
{
    set25519(p->x, gf0);
    set25519(p->y, gf1);
    set25519(p->z, gf1);
    set25519(p->t, gf0);
}

/* 只更新 X、Y、Z；T 失效，后面只能接倍点或打包 */
static void ge_from_p1_noT(Ge *r, const GeP1 *p)
{
    M(r->x, p->x, p->t);
    M(r->y, p->y, p->z);
    M(r->z, p->z, p->t);
}

static void ge_from_p1(Ge *r, const GeP1 *p)
{
    ge_from_p1_noT(r, p);
    M(r->t, p->x, p->y);
}

static void ge_dbl(GeP1 *r, const Ge *p)
{
    gf xx, yy, zz2, aa;

    S(xx, p->x);
    S(yy, p->y);
    S(zz2, p->z);
    A(zz2, zz2, zz2);
    A(aa, p->x, p->y);
    S(aa, aa);
    A(r->y, yy, xx);
    sub2(r->z, yy, xx);
    sub4(r->x, aa, r->y);
    sub4(r->t, zz2, r->z);
}

static void ge_to_cached(GeCach *r, const Ge *p)
{
    A(r->ypx, p->y, p->x);
    sub2(r->ymx, p->y, p->x);
    set25519(r->z, p->z);
    M(r->t2d, p->t, D2);
}

/* r = p ± q；neg 为公开值时才可用（分支） */
static void ge_add_cached(GeP1 *r, const Ge *p, const GeCach *q, int neg)
{
    gf a, b, t, zz2;

    A(a, p->y, p->x);
    sub2(b, p->y, p->x);
    M(a, a, neg ? q->ymx : q->ypx);
    M(b, b, neg ? q->ypx : q->ymx);
    M(t, q->t2d, p->t);
    M(zz2, p->z, q->z);
    A(zz2, zz2, zz2);
    sub2(r->x, a, b);
    A(r->y, a, b);
    if (neg) {
        sub2(r->z, zz2, t);
        A(r->t, zz2, t);
    } else {
        A(r->z, zz2, t);
        sub2(r->t, zz2, t);
    }
}

static void ge_madd(GeP1 *r, const Ge *p, const GeNiels *q, int neg)
{
    gf a, b, t, zz2;

    A(a, p->y, p->x);
    sub2(b, p->y, p->x);
    M(a, a, neg ? q->ymx : q->ypx);
    M(b, b, neg ? q->ypx : q->ymx);
    M(t, q->xy2d, p->t);
    A(zz2, p->z, p->z);
    sub2(r->x, a, b);
    A(r->y, a, b);
    if (neg) {
        sub2(r->z, zz2, t);
        A(r->t, zz2, t);
    } else {
        A(r->z, zz2, t);
        sub2(r->t, zz2, t);
    }
}

static void ge_pack(uint8_t *out, const Ge *p)
{
    gf tx, ty, zi;

    inv25519(zi, p->z);
    M(tx, p->x, zi);
    M(ty, p->y, zi);
    pack25519(out, ty);
    out[31] ^= (uint8_t)(par25519(tx) << 7);
}

/*
 * 基点预计算（首次使用时生成，Z 统一批量求逆成 Niels 形式）：
 *   g_base_pre[i][j] = (j+1)·256^i·B    签名 / 密钥生成，常时查表
 *   g_base_odd[j]    = (2j+1)·B         验签 wNAF-8，公开标量
 */
enum { BASE_POS = 32, BASE_DIG = 8, BASE_ODD = 64 };
static GeNiels g_base_pre[BASE_POS][BASE_DIG];
static GeNiels g_base_odd[BASE_ODD];
static ClOnce g_base_pre_once;

static void ge_add_p3(Ge *r, const Ge *p, const GeCach *q)
{
    GeP1 t;

    ge_add_cached(&t, p, q, 0);
    ge_from_p1(r, &t);
}

static void ge_batch_niels(GeNiels *out, const Ge *in, int n)
{
    gf acc[BASE_ODD];
    gf inv, zi, x, y;
    int i;

    set25519(acc[0], in[0].z);
    for (i = 1; i < n; i++)
        M(acc[i], acc[i - 1], in[i].z);
    inv25519(inv, acc[n - 1]);
    for (i = n - 1; i >= 0; i--) {
        if (i > 0) {
            M(zi, inv, acc[i - 1]);
            M(inv, inv, in[i].z);
        } else {
            set25519(zi, inv);
        }
        M(x, in[i].x, zi);
        M(y, in[i].y, zi);
        A(out[i].ypx, y, x);
        fe_carry(out[i].ypx);
        Z(out[i].ymx, y, x);
        M(out[i].xy2d, x, y);
        M(out[i].xy2d, out[i].xy2d, D2);
    }
}

static void ge_base_pre_init(void)
{
    Ge b, w[BASE_ODD];
    GeCach bc;
    GeP1 t;
    int i, j, k;

    if (!cl_once_begin(&g_base_pre_once))
        return;
    fe_const_init();

    set25519(b.x, X);
    set25519(b.y, Y);
    set25519(b.z, gf1);
    M(b.t, X, Y);

    /* 奇数倍：步长 2B */
    ge_dbl(&t, &b);
    ge_from_p1(&w[1], &t);
    ge_to_cached(&bc, &w[1]);
    w[0] = b;
    for (j = 1; j < BASE_ODD; j++)
        ge_add_p3(&w[j], &w[j - 1], &bc);
    ge_batch_niels(g_base_odd, w, BASE_ODD);

    for (i = 0; i < BASE_POS; i++) {
        ge_to_cached(&bc, &b);
        w[0] = b;
        for (j = 1; j < BASE_DIG; j++)
            ge_add_p3(&w[j], &w[j - 1], &bc);
        ge_batch_niels(g_base_pre[i], w, BASE_DIG);
        for (k = 0; k < 8; k++) { /* b ← 256·b */
            ge_dbl(&t, &b);
            ge_from_p1(&b, &t);
        }
    }
    cl_once_end(&g_base_pre_once, 1);
}

static void gf_cmov(gf r, const gf p, uint64_t mask)
{
    int i;

    for (i = 0; i < 5; i++)
        r[i] ^= mask & (r[i] ^ p[i]);
}

/* 常时选取 b·256^pos·B，b∈[-8,8]；b=0 得恒等元 */
static void ge_select_base(GeNiels *t, int pos, int b)
{
    GeNiels minust;
    uint64_t neg = (uint64_t)0 - (uint64_t)((uint32_t)b >> 31);
    uint32_t babs = (uint32_t)((b ^ (int)neg) - (int)neg);
    int i;

    set25519(t->ypx, gf1);
    set25519(t->ymx, gf1);
    set25519(t->xy2d, gf0);
    for (i = 0; i < BASE_DIG; i++) {
        uint32_t x = babs ^ (uint32_t)(i + 1);
        uint64_t mask = (uint64_t)0 - (uint64_t)((x - 1u) >> 31);

        gf_cmov(t->ypx, g_base_pre[pos][i].ypx, mask);
        gf_cmov(t->ymx, g_base_pre[pos][i].ymx, mask);
        gf_cmov(t->xy2d, g_base_pre[pos][i].xy2d, mask);
    }

    set25519(minust.ypx, t->ymx);
    set25519(minust.ymx, t->ypx);
    Z(minust.xy2d, gf0, t->xy2d);
    gf_cmov(t->ypx, minust.ypx, neg);
    gf_cmov(t->ymx, minust.ymx, neg);
    gf_cmov(t->xy2d, minust.xy2d, neg);
}

/* p = s·B，常数时间；s < 2^255 */
static void ge_scalarbase(Ge *p, const uint8_t *s)
{
    int8_t e[64];
    int8_t carry;
    GeNiels t;
    GeP1 u;
    int i;

    ge_base_pre_init();

    for (i = 0; i < 32; i++) {
        e[2 * i + 0] = (int8_t)(s[i] & 15);
        e[2 * i + 1] = (int8_t)((s[i] >> 4) & 15);
    }
    /* 有符号 nibble：-8..8 */
    carry = 0;
    for (i = 0; i < 63; i++) {
        e[i] = (int8_t)(e[i] + carry);
        carry = (int8_t)((e[i] + 8) >> 4);
        e[i] = (int8_t)(e[i] - carry * 16);
    }
    e[63] = (int8_t)(e[63] + carry);

    ge_set0(p);

    /* 先加奇 nibble（高），再 ×16，再加偶 nibble（低） */
    for (i = 1; i < 64; i += 2) {
        ge_select_base(&t, i / 2, e[i]);
        ge_madd(&u, p, &t, 0);
        ge_from_p1(p, &u);
    }
    for (i = 0; i < 4; i++) {
        ge_dbl(&u, p);
        if (i < 3)
            ge_from_p1_noT(p, &u);
        else
            ge_from_p1(p, &u);
    }
    for (i = 0; i < 64; i += 2) {
        ge_select_base(&t, i / 2, e[i]);
        ge_madd(&u, p, &t, 0);
        ge_from_p1(p, &u);
    }
    cl_secure_zero(e, sizeof(e));
    cl_secure_zero(&t, sizeof(t));
    cl_secure_zero(&u, sizeof(u));
}

/* 宽度 w 的 NAF：非零位都是奇数且 |d| < 2^(w-1)。s < 2^255。 */
static void scalar_wnaf(int8_t naf[256], const uint8_t s[32], int w)
{
    uint64_t x[5];
    const uint64_t width = (uint64_t)1 << w;
    uint64_t carry = 0;
    int pos = 0, i;

    for (i = 0; i < 4; i++)
        x[i] = load_le64(s + 8 * i);
    x[4] = 0;
    memset(naf, 0, 256);
    while (pos < 256) {
        int idx = pos >> 6, bit = pos & 63;
        uint64_t buf = x[idx] >> bit;
        uint64_t win;

        if (bit > 64 - w)
            buf |= x[idx + 1] << (64 - bit);
        win = carry + (buf & (width - 1));
        if ((win & 1u) == 0) {
            pos++;
            continue;
        }
        if (win < width / 2) {
            carry = 0;
            naf[pos] = (int8_t)win;
        } else {
            carry = 1;
            naf[pos] = (int8_t)((int)win - (int)width);
        }
        pos += w;
    }
}

/* r = a·P + b·B，Straus + wNAF。变时，只能用于公开输入（验签）。 */
static void ge_double_scalarmult_vartime(Ge *r, const uint8_t *a, const Ge *p,
                                         const uint8_t *b)
{
    int8_t na[256], nb[256];
    GeCach tab[8], p2c;
    Ge cur, p2;
    GeP1 t;
    int i;

    ge_base_pre_init();
    scalar_wnaf(na, a, 5);
    scalar_wnaf(nb, b, 8);

    /* 1P,3P,..,15P */
    ge_to_cached(&tab[0], p);
    ge_dbl(&t, p);
    ge_from_p1(&p2, &t);
    ge_to_cached(&p2c, &p2);
    cur = *p;
    for (i = 1; i < 8; i++) {
        ge_add_p3(&cur, &cur, &p2c);
        ge_to_cached(&tab[i], &cur);
    }

    ge_set0(r);
    for (i = 255; i >= 0 && na[i] == 0 && nb[i] == 0; i--) {
    }
    for (; i >= 0; i--) {
        ge_dbl(&t, r);
        if (na[i] != 0) {
            int d = na[i];

            ge_from_p1(r, &t);
            ge_add_cached(&t, r, &tab[(d < 0 ? -d : d) >> 1], d < 0);
        }
        if (nb[i] != 0) {
            int d = nb[i];

            ge_from_p1(r, &t);
            ge_madd(&t, r, &g_base_odd[(d < 0 ? -d : d) >> 1], d < 0);
        }
        ge_from_p1_noT(r, &t);
    }
}

/* 约简到 [0, L) —— TweetNaCl modL */
static void modL(uint8_t *r, int64_t x[64])
{
    int64_t carry;
    int i, j;

    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256; /* carry 可为负，左移是未定义行为 */
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (int64_t)L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++)
        x[j] -= carry * (int64_t)L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce(uint8_t *r)
{
    int64_t x[64];
    int i;

    for (i = 0; i < 64; i++)
        x[i] = (int64_t)r[i];
    for (i = 0; i < 64; i++)
        r[i] = 0;
    modL(r, x);
}

/* s = a*b + c  (all little-endian 32-byte), then mod L into s (32 bytes) */
static void muladd_modL(uint8_t *s, const uint8_t *a, const uint8_t *b,
                        const uint8_t *c)
{
    int64_t x[64];
    int i, j;

    for (i = 0; i < 64; i++)
        x[i] = 0;
    for (i = 0; i < 32; i++)
        x[i] = (int64_t)c[i];
    for (i = 0; i < 32; i++)
        for (j = 0; j < 32; j++)
            x[i + j] += (int64_t)a[i] * (int64_t)b[j];
    modL(s, x);
}

static int ge_unpackneg(Ge *r, const uint8_t p[32])
{
    gf t, chk, num, den, den2, den4, den6;

    fe_const_init();
    set25519(r->z, gf1);
    unpack25519(r->y, p);
    S(num, r->y);
    M(den, num, D);
    Z(num, num, r->z);
    A(den, r->z, den);

    S(den2, den);
    S(den4, den2);
    M(den6, den4, den2);
    M(t, den6, num);
    M(t, t, den);

    pow2523(t, t);
    M(t, t, num);
    M(t, t, den);
    M(t, t, den);
    M(r->x, t, den);

    S(chk, r->x);
    M(chk, chk, den);
    if (neq25519(chk, num))
        M(r->x, r->x, I);

    S(chk, r->x);
    M(chk, chk, den);
    if (neq25519(chk, num))
        return -1;

    if (par25519(r->x) == (p[31] >> 7))
        Z(r->x, gf0, r->x);

    M(r->t, r->x, r->y);
    return 0;
}

static void clamp_ed_scalar(uint8_t a[32])
{
    a[0] &= 248;
    a[31] &= 63;
    a[31] |= 64;
}

static void clamp_x25519(uint8_t k[32])
{
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
}

static int ed25519_derive_pub(uint8_t pub[32], const uint8_t seed[32],
                              uint8_t az[64])
{
    Ge p;

    sha512(seed, 32, az);
    clamp_ed_scalar(az);
    ge_scalarbase(&p, az);
    ge_pack(pub, &p);
    cl_secure_zero(&p, sizeof(p));
    return CryptoOK;
}

/* ---------------- X25519 (RFC 7748) ---------------- */

/* fe51 后端（5×51-bit limb）。暴露给 fe64 差分测试。 */
void x25519_scalarmult_fe51(uint8_t *q, const uint8_t *n, const uint8_t *p)
{
    uint8_t z[32];
    int64_t r;
    int i;
    gf x, a, b, c, d, e, f;

    for (i = 0; i < 32; i++)
        z[i] = n[i];
    clamp_x25519(z);

    unpack25519(x, p);
    set25519(b, x);
    set25519(a, gf0);
    set25519(c, gf0);
    set25519(d, gf0);
    a[0] = 1;
    d[0] = 1;

    for (i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, (int)r);
        sel25519(c, d, (int)r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, gf121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, (int)r);
        sel25519(c, d, (int)r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(q, a);
    cl_secure_zero(z, sizeof(z));
}

/*
 * 固定基：s·B_ed → Montgomery u=(Z+Y)/(Z-Y)。
 * 复用 Ed25519 ge_scalarbase 表，keygen 可接近 Ed25519 速度。
 */
static void x25519_scalarmult_base(uint8_t *q, const uint8_t *n)
{
    uint8_t z[32];
    Ge p;
    gf zp, zm, inv;

    memcpy(z, n, 32);
    clamp_x25519(z);
    ge_scalarbase(&p, z);
    /* u = (Z+Y)/(Z-Y) */
    A(zp, p.z, p.y);
    Z(zm, p.z, p.y);
    inv25519(inv, zm);
    M(zp, zp, inv);
    pack25519(q, zp);
    cl_secure_zero(z, sizeof(z));
    cl_secure_zero(&p, sizeof(p));
}

static int x25519_is_basepoint(const uint8_t p[32])
{
    int i;
    int ok = (p[0] == 9);

    for (i = 1; i < 32; i++)
        ok &= (p[i] == 0);
    return ok;
}

/* Broadwell 及以后（x86 BMI2+ADX 汇编），或 aarch64（可移植 C）：4×64 fe64；
 * 其余回落 fe51。固定基走 Edwards 表。 */
static void x25519_scalarmult(uint8_t *q, const uint8_t *n, const uint8_t *p)
{
    if (x25519_is_basepoint(p)) {
        x25519_scalarmult_base(q, n);
        return;
    }
    if (x25519_fe64_available()) {
        x25519_scalarmult_fe64(q, n, p);
        return;
    }
    x25519_scalarmult_fe51(q, n, p);
}

/* ---------------- public key ops ---------------- */

void c25519_key_clear(C25519Key *key)
{
    if (key != NULL)
        cl_secure_zero(key, sizeof(*key));
}

int c25519_generate(C25519Key *key, AsymmetricAlgorithm algorithm)
{
    uint8_t az[64];
    int rc;

    if (key == NULL)
        return CryptoErrParam;
    if (algorithm != AsymmetricEd25519 && algorithm != AsymmetricX25519)
        return CryptoErrAlgo;

    memset(key, 0, sizeof(*key));
    key->algorithm = algorithm;
    rc = crypto_random(key->seed, 32);
    if (rc != CryptoOK)
        return rc;

    if (algorithm == AsymmetricEd25519) {
        ed25519_derive_pub(key->pub, key->seed, az);
        cl_secure_zero(az, sizeof(az));
    } else {
        uint8_t base[32] = { 9 };
        uint8_t sk[32];

        memcpy(sk, key->seed, 32);
        x25519_scalarmult(key->pub, sk, base);
        cl_secure_zero(sk, sizeof(sk));
    }
    key->has_private = 1;
    return CryptoOK;
}

int c25519_import_blob(const CryptoEccKeyBlob *blob, C25519Key *key)
{
    uint8_t az[64];
    uint8_t expect[32];

    if (blob == NULL || key == NULL)
        return CryptoErrParam;
    if (blob->algorithm != AsymmetricEd25519 &&
        blob->algorithm != AsymmetricX25519)
        return CryptoErrAlgo;
    if (blob->qx_len != 32)
        return CryptoErrFormat;

    memset(key, 0, sizeof(*key));
    key->algorithm = blob->algorithm;
    memcpy(key->pub, blob->qx, 32);

    if (!blob->has_private) {
        key->has_private = 0;
        return CryptoOK;
    }
    if (blob->d_len != 32)
        return CryptoErrFormat;

    memcpy(key->seed, blob->d, 32);
    if (blob->algorithm == AsymmetricEd25519) {
        ed25519_derive_pub(expect, key->seed, az);
        cl_secure_zero(az, sizeof(az));
    } else {
        uint8_t base[32] = { 9 };
        uint8_t sk[32];

        memcpy(sk, key->seed, 32);
        x25519_scalarmult(expect, sk, base);
        cl_secure_zero(sk, sizeof(sk));
    }
    if (cl_ct_memcmp(expect, key->pub, 32) != 0)
        return CryptoErrKey;

    key->has_private = 1;
    return CryptoOK;
}

int c25519_export_blob(const C25519Key *key, int is_private,
                       CryptoEccKeyBlob *blob)
{
    if (key == NULL || blob == NULL)
        return CryptoErrParam;
    if (is_private && !key->has_private)
        return CryptoErrKey;

    memset(blob, 0, sizeof(*blob));
    blob->algorithm = key->algorithm;
    memcpy(blob->qx, key->pub, 32);
    blob->qx_len = 32;
    blob->qy_len = 0;
    if (is_private) {
        memcpy(blob->d, key->seed, 32);
        blob->d_len = 32;
        blob->has_private = 1;
    }
    return CryptoOK;
}

int ed25519_sign(const C25519Key *key,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    uint8_t az[64], r[64], hram[64];
    Ge p;
    uint8_t R[32], S[32];

    if (key == NULL || sig == NULL || sig_len == NULL)
        return CryptoErrParam;
    if (key->algorithm != AsymmetricEd25519)
        return CryptoErrAlgo;
    if (!key->has_private)
        return CryptoErrKey;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;
    *sig_len = 64;
    if (sig_cap < 64)
        return CryptoErrSize;

    sha512(key->seed, 32, az);
    clamp_ed_scalar(az);

    /* r = H(az[32..63] || M) */
    sha512_2(az + 32, 32, msg, msg_len, r);
    reduce(r);
    ge_scalarbase(&p, r);
    ge_pack(R, &p);

    /* k = H(R || A || M) */
    sha512_3(R, 32, key->pub, 32, msg, msg_len, hram);
    reduce(hram);

    /* S = (r + k * a) mod L */
    muladd_modL(S, hram, az, r);

    memcpy(sig, R, 32);
    memcpy(sig + 32, S, 32);
    cl_secure_zero(az, sizeof(az));
    cl_secure_zero(r, sizeof(r));
    cl_secure_zero(hram, sizeof(hram));
    cl_secure_zero(&p, sizeof(p)); /* R 的 Z 坐标会泄露 nonce 的信息 */
    return CryptoOK;
}

int ed25519_verify(const C25519Key *key,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len)
{
    uint8_t hram[64];
    Ge p, q;
    uint8_t t[32];
    int i;

    if (key == NULL || sig == NULL)
        return CryptoErrParam;
    if (key->algorithm != AsymmetricEd25519)
        return CryptoErrAlgo;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;
    if (sig_len != 64)
        return CryptoErrFormat;

    /* S 必须严格小于 L（RFC 8032，小端） */
    for (i = 31; i >= 0; i--) {
        if (sig[32 + i] < L[i])
            break;
        if (sig[32 + i] > L[i])
            return CryptoErrAuth;
        if (i == 0)
            return CryptoErrAuth; /* S == L */
    }

    if (ge_unpackneg(&q, key->pub) != 0)
        return CryptoErrAuth;

    sha512_3(sig, 32, key->pub, 32, msg, msg_len, hram);
    reduce(hram);
    ge_double_scalarmult_vartime(&p, hram, &q, sig + 32);
    ge_pack(t, &p);

    if (cl_ct_memcmp(t, sig, 32) != 0)
        return CryptoErrAuth;
    return CryptoOK;
}

int x25519_agree(const C25519Key *my_private, const C25519Key *peer_public,
                 uint8_t *secret, size_t secret_cap, size_t *secret_len)
{
    if (my_private == NULL || peer_public == NULL || secret == NULL ||
        secret_len == NULL)
        return CryptoErrParam;
    if (!my_private->has_private)
        return CryptoErrKey;
    if (my_private->algorithm != AsymmetricX25519 ||
        peer_public->algorithm != AsymmetricX25519)
        return CryptoErrAlgo;
    if (secret_cap < 32)
        return CryptoErrSize;

    x25519_scalarmult(secret, my_private->seed, peer_public->pub);
    *secret_len = 32;

    /* RFC: reject all-zero shared secret (low-order points) */
    {
        uint8_t acc = 0;
        size_t i;

        for (i = 0; i < 32; i++)
            acc |= secret[i];
        if (acc == 0)
            return CryptoErrAuth;
    }
    return CryptoOK;
}
