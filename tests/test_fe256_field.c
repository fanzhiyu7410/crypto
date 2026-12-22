/*
 * P-256 / SM2 专用域运算与 safegcd 模逆的差分测试。
 * 参照实现是通用 CIOS（mont_inline.h），各专用实现（可移植 C、MULX/ADX、
 * aarch64 汇编）必须逐位一致；输入覆盖 0、1、p-1 与全 1/全 0 肢的边界组合。
 */
#include "test_framework.h"

#include "bignum/bignum.h"
#include "bignum/modinv64.h"
#include "bignum/mont_adx.h"
#include "bignum/mont_inline.h"
#include "ecc/fe256_p256_mont.h"
#include "ecc/fe256_sm2_mont.h"
#include "ecc/fe256_x86.h"

#include <string.h>

#if CL_HAVE_MODINV64

static const uint64_t P256_P[4] = {
    0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL, 0, 0xFFFFFFFF00000001ULL};
static const uint64_t SM2_P[4] = {
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFEFFFFFFFFULL};
static const uint64_t P256_N[4] = {
    0xF3B9CAC2FC632551ULL, 0xBCE6FAADA7179E84ULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFF00000000ULL};
static const uint64_t SM2_N[4] = {
    0x53BBF40939D54123ULL, 0x7203DF6B21C6052BULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFEFFFFFFFFULL};

static uint64_t g_rng = 0x9E3779B97F4A7C15ULL;

static uint64_t rnd64(void)
{
    uint64_t z;

    g_rng += 0x9E3779B97F4A7C15ULL;
    z = g_rng;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static int geq(const uint64_t *a, const uint64_t *m, int n)
{
    int i;

    for (i = n - 1; i >= 0; i--) {
        if (a[i] != m[i])
            return a[i] > m[i];
    }
    return 1;
}

/* 每肢从 {0, 全 1, 1, 高位掩码, 随机} 里取，偏向进位链边界 */
static void pick(uint64_t *a, const uint64_t *m, int n, int iter)
{
    int i;

    if (iter < 3) {
        memset(a, 0, sizeof(uint64_t) * (size_t)n);
        if (iter == 1)
            a[0] = 1;
        if (iter == 2) {
            memcpy(a, m, sizeof(uint64_t) * (size_t)n);
            a[0] -= 1; /* m 为奇数，不借位 */
        }
        return;
    }
    do {
        for (i = 0; i < n; i++) {
            uint64_t r = rnd64();

            switch (r & 7u) {
            case 0: a[i] = 0; break;
            case 1: a[i] = ~(uint64_t)0; break;
            case 2: a[i] = 1; break;
            case 3: a[i] = 0xFFFFFFFF00000000ULL; break;
            case 4: a[i] = 0x00000000FFFFFFFFULL; break;
            default: a[i] = rnd64(); break;
            }
        }
        if (m[n - 1] >> 32 == 0)
            a[n - 1] &= 0x1FFu; /* 521 位顶肢 */
    } while (geq(a, m, n));
}

static void ref_add(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                    const uint64_t m[4])
{
    unsigned __int128 s = 0;
    uint64_t t[4], c;
    int i;

    for (i = 0; i < 4; i++) {
        s += (unsigned __int128)a[i] + b[i];
        t[i] = (uint64_t)s;
        s >>= 64;
    }
    c = (uint64_t)s;
    if (c || geq(t, m, 4)) {
        uint64_t bw = 0;

        for (i = 0; i < 4; i++) {
            unsigned __int128 d = (unsigned __int128)t[i] - m[i] - bw;

            t[i] = (uint64_t)d;
            bw = (uint64_t)(d >> 64) & 1u;
        }
    }
    memcpy(r, t, sizeof(t));
}

#define CHECK4(got, want) CHECK(memcmp((got), (want), 32) == 0)

static void field_diff(const uint64_t p[4], int sm2)
{
    int i;

    for (i = 0; i < 20000; i++) {
        uint64_t a[4], b[4], want[4], wsqr[4], wadd[4], got[4], back[4];

        pick(a, p, 4, i % 16);
        pick(b, p, 4, (i / 16) % 16);
        cl_mont_mul4_inline(want, a, b, p, 1);
        cl_mont_mul4_inline(wsqr, a, a, p, 1);
        ref_add(wadd, a, b, p);

        if (sm2) {
            fe_sm2_mul_c(got, a, b);
            CHECK4(got, want);
            fe_sm2_mul(got, a, b);
            CHECK4(got, want);
            fe_sm2_sqr(got, a);
            CHECK4(got, wsqr);
            fe_sm2_add(got, a, b);
            CHECK4(got, wadd);
            fe_sm2_sub(back, got, b);
            CHECK4(back, a);
            memcpy(got, a, 32);
            fe_sm2_mul(got, got, b); /* 原地 */
            CHECK4(got, want);
        } else {
            fe_p256_mul_mont(got, a, b);
            CHECK4(got, want);
            fe_p256_sqr_mont(got, a);
            CHECK4(got, wsqr);
            fe_p256_add(got, a, b);
            CHECK4(got, wadd);
            fe_p256_sub(back, got, b);
            CHECK4(back, a);
        }
#if FE256_X86
        if (sm2) {
            fe_sm2_add_x86(got, a, b);
            CHECK4(got, wadd);
            fe_sm2_sub_x86(back, got, b);
        } else {
            fe_p256_add_x86(got, a, b);
            CHECK4(got, wadd);
            fe_p256_sub_x86(back, got, b);
        }
        CHECK4(back, a);
        if (cl_mont_mul256_adx_available()) {
            if (sm2) {
                fe_sm2_mul_adx(got, a, b);
                CHECK4(got, want);
                fe_sm2_sqr_adx(got, a);
            } else {
                fe_p256_mul_adx(got, a, b);
                CHECK4(got, want);
                fe_p256_sqr_adx(got, a);
            }
            CHECK4(got, wsqr);
        }
#endif
    }
}

TEST(fe256_field, p256_diff)
{
    field_diff(P256_P, 0);
}

TEST(fe256_field, sm2_diff)
{
    field_diff(SM2_P, 1);
}

/* 朴素 a·b mod m（移位加），n 肢 */
static void slow_mulmod(uint64_t *r, const uint64_t *a, const uint64_t *b,
                        const uint64_t *m, int n)
{
    uint64_t acc[9] = {0};
    int bit, i;

    for (bit = 64 * n - 1; bit >= 0; bit--) {
        int pass;

        for (pass = 0; pass < 2; pass++) {
            const uint64_t *add = pass ? b : acc;
            unsigned __int128 s = 0;
            uint64_t t[9], carry;

            if (pass && !((a[bit / 64] >> (bit % 64)) & 1u))
                continue;
            for (i = 0; i < n; i++) {
                s += (unsigned __int128)acc[i] + add[i];
                t[i] = (uint64_t)s;
                s >>= 64;
            }
            carry = (uint64_t)s;
            if (carry || geq(t, m, n)) {
                uint64_t bw = 0;

                for (i = 0; i < n; i++) {
                    unsigned __int128 d =
                        (unsigned __int128)t[i] - m[i] - bw;

                    t[i] = (uint64_t)d;
                    bw = (uint64_t)(d >> 64) & 1u;
                }
            }
            memcpy(acc, t, sizeof(uint64_t) * (size_t)n);
        }
    }
    memcpy(r, acc, sizeof(uint64_t) * (size_t)n);
}

static void modinv_check(const uint64_t *m, int n, int iters)
{
    int i;

    for (i = 0; i < iters; i++) {
        uint64_t a[9], inv[9], prod[9], one[9] = {1}, zero[9] = {0};
        int rc;

        pick(a, m, n, i);
        rc = cl_modinv64(inv, a, m, n);
        if (memcmp(a, zero, sizeof(uint64_t) * (size_t)n) == 0) { /* 0 无逆元 */
            CHECK(rc == -1);
            CHECK(memcmp(inv, zero, sizeof(uint64_t) * (size_t)n) == 0);
            continue;
        }
        CHECK(rc == 0);
        CHECK(!geq(inv, m, n));
        slow_mulmod(prod, a, inv, m, n);
        CHECK(memcmp(prod, one, sizeof(uint64_t) * (size_t)n) == 0);
    }
}

TEST(modinv64, all_moduli)
{
    static const uint64_t p384[6] = {
        0x00000000FFFFFFFFULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFEULL,
        0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
    static const uint64_t n384[6] = {
        0xECEC196ACCC52973ULL, 0x581A0DB248B0A77AULL, 0xC7634D81F4372DDFULL,
        0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL};
    static const uint64_t p521[9] = {
        ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, 0x1FFULL};
    static const uint64_t n521[9] = {
        0xBB6FB71E91386409ULL, 0x3BB5C9B8899C47AEULL, 0x7FCC0148F709A5D0ULL,
        0x51868783BF2F966BULL, 0xFFFFFFFFFFFFFFFAULL, ~0ULL, ~0ULL, ~0ULL,
        0x1FFULL};

    modinv_check(P256_P, 4, 2000);
    modinv_check(SM2_P, 4, 2000);
    modinv_check(P256_N, 4, 2000);
    modinv_check(SM2_N, 4, 2000);
    modinv_check(p384, 6, 1000);
    modinv_check(n384, 6, 1000);
    modinv_check(p521, 9, 500);
    modinv_check(n521, 9, 500);
}

static void rand_bn(Bn *a, int n)
{
    int i;

    bn_init(a);
    for (i = 0; i < n; i++) {
        uint64_t r = rnd64();

        /* 多放 0 / 全 1 肢，逼出试商修正与加回分支 */
        a->limb[i] = (r & 3u) == 0 ? 0u
                     : (r & 3u) == 1 ? 0xFFFFFFFFu : (uint32_t)(r >> 32);
    }
    a->n = n;
    while (a->n > 0 && a->limb[a->n - 1] == 0)
        a->n--;
}

/* a = q·m + r（r < m）构造，再要求 bn_mod(a, m) == r */
TEST(bignum, mod_constructed)
{
    int i;

    for (i = 0; i < 20000; i++) {
        Bn m, q, r, a, got;

        rand_bn(&m, 1 + (int)(rnd64() % 20u));
        if (bn_is_zero(&m))
            continue;
        rand_bn(&q, (int)(rnd64() % 20u));
        do {
            rand_bn(&r, (int)(rnd64() % (unsigned)(m.n + 1)));
        } while (bn_cmp(&r, &m) >= 0);
        CHECK(bn_mul(&a, &q, &m) == 0);
        CHECK(bn_add(&a, &a, &r) == 0);
        CHECK(bn_mod(&got, &a, &m) == 0);
        CHECK(bn_cmp(&got, &r) == 0);
    }
}

#endif /* CL_HAVE_MODINV64 */
