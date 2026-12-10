/*
 * Curve25519 / Ed25519 / X25519
 * 域与点运算结构源自 TweetNaCl（公有领域），适配本库 SHA-512 与 API。
 * 规范: RFC 7748 (X25519), RFC 8032 (Ed25519)。
 */
#include "curve25519/curve25519.h"

#include "common/mem.h"
#include "digest/digest_internal.h"

#include <string.h>

typedef int64_t gf[16];

static const gf gf0;
static const gf gf1 = { 1 };
static const gf gf121665 = { 0xDB41, 1 };
static const gf D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const gf D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf X = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf Y = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const gf I = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

/* L = 2^252 + 27742317777372353535851937790883648493 */
static const uint8_t L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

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

static void car25519(gf o)
{
    int i;
    int64_t c;

    for (i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void sel25519(gf p, gf q, int b)
{
    int64_t c = ~(b - 1);
    int i;

    for (i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const gf n)
{
    int i, j;
    gf m, t;

    for (i = 0; i < 16; i++)
        t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        sel25519(t, m, (int)(1 - ((m[15] >> 16) & 1)));
        m[14] &= 0xffff;
    }
    for (i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)t[i];
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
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
    int i;

    for (i = 0; i < 16; i++)
        o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void Z(gf o, const gf a, const gf b)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b)
{
    int64_t t[31];
    int i, j;

    for (i = 0; i < 31; i++)
        t[i] = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++)
        o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void S(gf o, const gf a)
{
    M(o, a, a);
}

static void inv25519(gf o, const gf i)
{
    gf c;
    int a;

    for (a = 0; a < 16; a++)
        c[a] = i[a];
    for (a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4)
            M(c, c, i);
    }
    for (a = 0; a < 16; a++)
        o[a] = c[a];
}

static void pow2523(gf o, const gf i)
{
    gf c;
    int a;

    for (a = 0; a < 16; a++)
        c[a] = i[a];
    for (a = 250; a >= 0; a--) {
        S(c, c);
        if (a != 1)
            M(c, c, i);
    }
    for (a = 0; a < 16; a++)
        o[a] = c[a];
}

static void set25519(gf r, const gf a)
{
    int i;

    for (i = 0; i < 16; i++)
        r[i] = a[i];
}

typedef struct {
    gf x;
    gf y;
    gf z;
    gf t;
} Ge;

static void ge_add(Ge *r, Ge *p, Ge *q)
{
    gf a, b, c, d, tmp, e, f, g, h;

    Z(a, p->y, p->x);
    Z(tmp, q->y, q->x);
    M(a, a, tmp);
    A(b, p->x, p->y);
    A(tmp, q->x, q->y);
    M(b, b, tmp);
    M(c, p->t, q->t);
    M(c, c, D2);
    M(d, p->z, q->z);
    A(d, d, d);
    Z(e, b, a);
    Z(f, d, c);
    A(g, d, c);
    A(h, b, a);

    M(r->x, e, f);
    M(r->y, h, g);
    M(r->z, g, f);
    M(r->t, e, h);
}

static void ge_cswap(Ge *p, Ge *q, uint8_t b)
{
    sel25519(p->x, q->x, b);
    sel25519(p->y, q->y, b);
    sel25519(p->z, q->z, b);
    sel25519(p->t, q->t, b);
}

static void ge_pack(uint8_t *out, Ge *p)
{
    gf tx, ty, zi;

    inv25519(zi, p->z);
    M(tx, p->x, zi);
    M(ty, p->y, zi);
    pack25519(out, ty);
    out[31] ^= (uint8_t)(par25519(tx) << 7);
}

static void ge_scalarmult(Ge *p, Ge *q, const uint8_t *s)
{
    int i;

    set25519(p->x, gf0);
    set25519(p->y, gf1);
    set25519(p->z, gf1);
    set25519(p->t, gf0);
    for (i = 255; i >= 0; --i) {
        uint8_t b = (s[i / 8] >> (i & 7)) & 1;
        Ge t;

        ge_cswap(p, q, b);
        ge_add(&t, p, q);
        *q = t;
        ge_add(&t, p, p);
        *p = t;
        ge_cswap(p, q, b);
    }
}

static void ge_scalarbase(Ge *p, const uint8_t *s)
{
    Ge q;

    set25519(q.x, X);
    set25519(q.y, Y);
    set25519(q.z, gf1);
    M(q.t, X, Y);
    ge_scalarmult(p, &q, s);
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
            x[j] -= carry << 8;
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
    return CryptoOK;
}

/* ---------------- X25519 (RFC 7748) ---------------- */

static void x25519_scalarmult(uint8_t *q, const uint8_t *n, const uint8_t *p)
{
    uint8_t z[32];
    int64_t r;
    int i;
    gf x, a, b, c, d, e, f;

    for (i = 0; i < 32; i++)
        z[i] = n[i];
    clamp_x25519(z);

    unpack25519(x, p);
    for (i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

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
    return CryptoOK;
}

int ed25519_verify(const C25519Key *key,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len)
{
    uint8_t hram[64];
    Ge p, q, tpt;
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
    ge_scalarmult(&p, &q, hram);
    ge_scalarbase(&q, sig + 32);
    ge_add(&tpt, &p, &q);
    ge_pack(t, &tpt);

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
