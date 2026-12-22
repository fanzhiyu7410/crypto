#include "test_framework.h"

#include "bignum/bignum.h"
#include "bignum/ct_table.h"
#include "bignum/mont_ifma.h"
#include "common/cpu.h"
#include "common/random.h"
#include "rsa/rsa.h"

#include <string.h>

/*
 * RSA 私钥路径的常数时间运算，与逐位平方-乘（bn_mul + 试商 bn_mod）对拍。
 * 参考实现不用 Montgomery，也不用窗口。
 */

static int ref_exp(Bn *r, const Bn *base, const Bn *exp, const Bn *m)
{
    Bn acc, b, t;
    int i;

    bn_set_u32(&acc, 1);
    if (bn_mod(&b, base, m) != 0)
        return -1;
    for (i = bn_bitlen(exp) - 1; i >= 0; i--) {
        if (bn_mul(&t, &acc, &acc) != 0 || bn_mod(&acc, &t, m) != 0)
            return -1;
        if (bn_get_bit(exp, i) &&
            (bn_mul(&t, &acc, &b) != 0 || bn_mod(&acc, &t, m) != 0))
            return -1;
    }
    bn_copy(r, &acc);
    return 0;
}

static void random_limbs(Bn *a, int n)
{
    uint8_t buf[BN_LIMBS * 4];

    CHECK(cl_random_bytes(buf, (size_t)n * 4) == CryptoOK);
    CHECK(bn_from_bytes(a, buf, (size_t)n * 4) == 0);
}

/* kind 0：全 1（2^k-1，最容易进位溢出）；1：最高肢为 1；其余随机 */
static void make_mod(Bn *m, int n, int kind)
{
    random_limbs(m, n);
    if (kind == 0)
        memset(m->limb, 0xff, sizeof(uint32_t) * (size_t)n);
    else if (kind == 1)
        m->limb[n - 1] = 1;
    else
        m->limb[n - 1] |= 0x80000000u;
    m->limb[0] |= 1u;
    m->n = n;
}

static void make_exp(Bn *e, int n, int kind)
{
    bn_init(e);
    if (kind == 0) /* 0 */
        return;
    if (kind == 1) {
        bn_set_u32(e, 1);
    } else if (kind == 2) { /* 每个窗口都取最后一行 */
        memset(e->limb, 0xff, sizeof(uint32_t) * (size_t)n);
        e->n = n;
    } else {
        random_limbs(e, n);
    }
}

static void check_width(int n)
{
    int kind;

    for (kind = 0; kind < 4; kind++) {
        Bn m, base, exp, want, got;
        Mont ctx;

        make_mod(&m, n, kind);
        CHECK_OK(mont_init(&ctx, &m));
        make_exp(&exp, n, kind);
        if (kind == 0) {
            bn_init(&base);
        } else if (kind == 2) { /* m - 1 */
            bn_copy(&base, &m);
            base.limb[0] ^= 1u;
        } else {
            Bn t;

            random_limbs(&t, n);
            CHECK(bn_mod(&base, &t, &m) == 0);
        }
        CHECK(ref_exp(&want, &base, &exp, &m) == 0);
        CHECK_OK(bn_mod_exp_mont_ct(&got, &base, &exp, &ctx));
        CHECK(bn_cmp(&want, &got) == 0);
        CHECK_OK(bn_mod_exp_mont(&got, &base, &exp, &ctx));
        CHECK(bn_cmp(&want, &got) == 0);
    }
}

TEST(rsa_ct, mod_exp_matches_reference)
{
    /* 8/17/33：无缓存、P-521 式、奇数肢；24：不在 IFMA 档位；其余为 RSA 各档 */
    static const int widths[] = { 8, 16, 17, 24, 32, 33, 48, 64 };
    size_t i;
    int soft;

    for (soft = 0; soft < 3; soft++) {
        if (soft == 1)
            cl_cpu_features_override(1, 0);
        else if (soft == 2) /* 关掉 IFMA，留 ADX 汇编 */
            cl_cpu_features_override(
                1, cl_cpu_features_native() & ~(uint32_t)CL_CPU_AVX512IFMA);
        for (i = 0; i < sizeof(widths) / sizeof(widths[0]); i++)
            check_width(widths[i]);
        cl_cpu_features_override(0, 0);
    }
}

/* 双流：有 IFMA 时走向量内核，关掉后走标量 radix-2^52 内核 */
TEST(rsa_ct, crt2_matches_reference)
{
    static const int widths[] = { 16, 32, 48, 64 };
    size_t i;
    int soft, kind;

    for (soft = 0; soft < 2; soft++) {
        cl_cpu_features_override(soft, 0);
        for (i = 0; i < sizeof(widths) / sizeof(widths[0]); i++) {
            const int n = widths[i];

            for (kind = 0; kind < 4; kind++) {
                Bn p, q, bp, bq, ep, eq, wp, wq, gp, gq, t;
                Mont cp, cq;

                make_mod(&p, n, kind);
                make_mod(&q, n, 3 - kind);
                CHECK_OK(mont_init(&cp, &p));
                CHECK_OK(mont_init(&cq, &q));
                random_limbs(&t, n);
                CHECK(bn_mod(&bp, &t, &p) == 0);
                CHECK(bn_mod(&bq, &t, &q) == 0);
                make_exp(&ep, n, kind);
                make_exp(&eq, n, 3 - kind);
                CHECK(ref_exp(&wp, &bp, &ep, &p) == 0);
                CHECK(ref_exp(&wq, &bq, &eq, &q) == 0);
                CHECK_OK(bn_mod_exp_mont_crt2(&gp, &gq, &bp, &bq, &ep, &eq,
                                              &cp, &cq));
                CHECK(bn_cmp(&wp, &gp) == 0);
                CHECK(bn_cmp(&wq, &gq) == 0);
            }
        }
        cl_cpu_features_override(0, 0);
    }
}

TEST(rsa_ct, table_get)
{
    static uint64_t tab[CL_CT_TABLE_MAX * 80];
    static const uint32_t feats[] = { 0, CL_CPU_AVX2 };
    uint64_t out[80];
    int words, f;
    uint32_t idx;
    size_t i;

    for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++)
        tab[i] = (uint64_t)i * 0x9e3779b97f4a7c15ull + 1;
    for (f = 0; f < 3; f++) {
        if (f < 2)
            cl_cpu_features_override(1, feats[f] & cl_cpu_features_native());
        for (words = 1; words <= 80; words++) {
            for (idx = 0; idx < CL_CT_TABLE_MAX; idx += 7) {
                memset(out, 0xa5, sizeof(out));
                cl_ct_table_get(out, tab, 80, words, CL_CT_TABLE_MAX, idx);
                CHECK_BUF(tab + idx * 80, out, (size_t)words * 8);
            }
        }
        cl_cpu_features_override(0, 0);
    }
}

TEST(rsa_ct, bn_helpers)
{
    int i;

    for (i = 0; i < 300; i++) {
        const int na = 1 + i % 40, nm = 1 + (i * 7) % 40;
        Bn a, m, c, x, y, t;

        random_limbs(&a, na);
        random_limbs(&m, nm);
        if (bn_is_zero(&m))
            continue;
        CHECK(bn_ct_mod(&x, &a, &m) == 0);
        CHECK(bn_mod(&y, &a, &m) == 0);
        CHECK(bn_cmp(&x, &y) == 0);
        CHECK(bn_ct_eq(&x, &y));
        bn_add_u32(&y, &y, 1);
        CHECK(!bn_ct_eq(&x, &y));

        random_limbs(&c, nm);
        CHECK(bn_ct_mul_add(&x, &a, na, &m, nm, &c) == 0);
        CHECK(bn_mul(&t, &a, &m) == 0);
        bn_add(&y, &t, &c);
        CHECK(bn_cmp(&x, &y) == 0);
    }
}

static void check_key(const RsaKey *key)
{
    Bn t, u;

    bn_copy(&t, &key->p);
    t.limb[0] ^= 1u;
    CHECK(bn_mod(&u, &key->d, &t) == 0);
    CHECK(bn_cmp(&u, &key->dp) == 0);
    bn_copy(&t, &key->q);
    t.limb[0] ^= 1u;
    CHECK(bn_mod(&u, &key->d, &t) == 0);
    CHECK(bn_cmp(&u, &key->dq) == 0);
    CHECK(bn_mod_inverse(&u, &key->q, &key->p) == 0);
    CHECK(bn_cmp(&u, &key->qinv) == 0);
}

/* CRT、无 CRT 参数、只有 d 三种私钥给出同一结果；含非标准位数 */
TEST(rsa_ct, private_op_paths_agree)
{
    static const uint32_t sizes[] = { 512, 1024, 1088, 1536, 2048 };
    static RsaKey key, bare;
    size_t i;
    int j, soft;

    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        const size_t k = sizes[i] / 8;

        CHECK_OK(rsa_generate(&key, sizes[i]));
        check_key(&key);
        bare = key;
        bn_init(&bare.dp); /* 触发非 CRT 路径 */
        for (soft = 0; soft < 2; soft++) {
            cl_cpu_features_override(soft, 0);
            for (j = 0; j < 6; j++) {
                uint8_t in[256], s1[256], s2[256], back[256];
                size_t n = 0;

                memset(in, 0, sizeof(in)); /* j=0：全 0 输入 */
                if (j == 1)
                    in[k - 1] = 1;
                else if (j == 2) { /* n - 1 */
                    CHECK(bn_to_bytes(&key.n, in, k) == 0);
                    in[k - 1] ^= 1;
                } else if (j > 2)
                    CHECK(cl_random_bytes(in + 1, k - 1) == CryptoOK);
                CHECK_OK(rsa_private_raw(&key, in, k, s1, k, &n));
                CHECK_SIZE(n, k);
                CHECK_OK(rsa_private_raw(&bare, in, k, s2, k, &n));
                CHECK_BUF(s1, s2, k);
                CHECK_OK(rsa_public_raw(&key, s1, k, back, k, &n));
                CHECK_BUF(in, back, k);
            }
            cl_cpu_features_override(0, 0);
        }
    }
    rsa_key_clear(&key);
    rsa_key_clear(&bare);
}

/* p、q 肢数不同（各种长短组合）：CRT 约减与重组按各自宽度走 */
TEST(rsa_ct, unbalanced_primes)
{
    static const int bits[][2] = {
        { 640, 384 }, { 384, 640 }, { 256, 768 }, { 768, 256 }, { 544, 512 }
    };
    static RsaKey key;
    size_t i;

    for (i = 0; i < sizeof(bits) / sizeof(bits[0]); i++) {
        Bn pm1, qm1, phi;
        uint8_t in[160], out[160], back[160];
        size_t k, n = 0;

        memset(&key, 0, sizeof(key));
        bn_set_u32(&key.e, 65537);
        do {
            CHECK_OK(bn_random_prime(&key.p, bits[i][0], 0));
            CHECK_OK(bn_random_prime(&key.q, bits[i][1], 0));
            bn_copy(&pm1, &key.p);
            bn_copy(&qm1, &key.q);
            pm1.limb[0] ^= 1u;
            qm1.limb[0] ^= 1u;
        } while (bn_mod_u32(&pm1, 65537) == 0 || bn_mod_u32(&qm1, 65537) == 0);
        CHECK(bn_mul(&key.n, &key.p, &key.q) == 0);
        CHECK(bn_mul(&phi, &pm1, &qm1) == 0);
        {
            /* d = (k·phi + 1) / e */
            const uint64_t r = bn_mod_u32(&phi, 65537);
            uint32_t c = 1;
            Bn t;

            while ((c * r + 1) % 65537 != 0)
                c++;
            CHECK(bn_mul_u32(&t, &phi, c) == 0);
            bn_add_u32(&t, &t, 1);
            bn_div_u32(&key.d, NULL, &t, 65537);
        }
        key.has_private = 1;
        CHECK_OK(rsa_fill_crt(&key));
        check_key(&key);
        k = rsa_modulus_bytes(&key);
        memset(in, 0, sizeof(in));
        CHECK(cl_random_bytes(in + 1, k - 1) == CryptoOK);
        CHECK_OK(rsa_private_raw(&key, in, k, out, k, &n));
        CHECK_OK(rsa_public_raw(&key, out, k, back, k, &n));
        CHECK_BUF(in, back, k);
    }
    rsa_key_clear(&key);
}
