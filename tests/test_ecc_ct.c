#include "test_framework.h"

#include "bignum/bignum.h"
#include "common/cpu.h"
#include "ecc/ct_select.h"
#include "ecc/ecc.h"
#include "ecc/fe256.h"
#include "ecc/fe384.h"
#include "ecc/fe521.h"

#include <string.h>

/*
 * 常数时间标量乘与变时的 Shamir 联合窗（ecc_point_mul2，验签路径）对拍。
 * 两者除域运算外没有共用代码。
 */

static const AsymmetricAlgorithm CURVES[] = {
    AsymmetricECC256, AsymmetricSM2, AsymmetricECC384, AsymmetricECC512
};

static int mul_x_key(Bn *x, const Bn *k, const EccKey *key)
{
    if (fe256_curve_ok(key->curve))
        return fe256_point_mul_x_key(x, k, key, key->curve);
    if (fe384_curve_ok(key->curve))
        return fe384_point_mul_x_key(x, k, key, key->curve);
    return fe521_point_mul_x_key(x, k, key, key->curve);
}

/* ref = k·p：第一个点传 other（系数 0），避开固定基分支 */
static int ref_mul(EccPoint *ref, const Bn *k, const EccPoint *p,
                   const EccPoint *other, const EccCurve *curve)
{
    Bn zero;

    bn_init(&zero);
    return ecc_point_mul2(ref, &zero, other, k, p, curve);
}

static int same_point(const EccPoint *a, const EccPoint *b)
{
    return bn_cmp(&a->x, &b->x) == 0 && bn_cmp(&a->y, &b->y) == 0 &&
           bn_is_one(&a->z) && bn_is_one(&b->z);
}

/* 三条路径（固定基、一次性基点、公钥缓存表）都与参考一致时返回 1 */
static int check_scalar(const Bn *k, const EccKey *key, const EccPoint *g)
{
    const EccCurve *curve = key->curve;
    EccPoint ref, got;
    Bn x;

    if (ref_mul(&ref, k, g, &key->pub, curve) != CryptoOK ||
        ecc_point_mul_g(&got, k, curve) != CryptoOK || !same_point(&ref, &got))
        return 0;
    if (ref_mul(&ref, k, &key->pub, &key->pub, curve) != CryptoOK ||
        ecc_point_mul(&got, k, &key->pub, curve) != CryptoOK ||
        !same_point(&ref, &got))
        return 0;
    if (mul_x_key(&x, k, key) != CryptoOK || bn_cmp(&x, &ref.x) != 0)
        return 0;
    return 1;
}

static void run_curve(AsymmetricAlgorithm alg)
{
    static EccKey key;
    const EccCurve *curve;
    EccPoint g;
    Bn k, one;
    int i, j, bits;

    CHECK_OK(ecc_generate(&key, alg));
    curve = key.curve;
    bn_copy(&g.x, &curve->gx);
    bn_copy(&g.y, &curve->gy);
    bn_set_u32(&g.z, 1);
    bn_set_u32(&one, 1);
    bits = bn_bitlen(&curve->n);

    /* 两端的小偏移：会触发最后一次加法里的倍点 */
    for (i = 1; i <= 140; i++) {
        bn_set_u32(&k, (uint32_t)i);
        CHECK(check_scalar(&k, &key, &g));
        CHECK(bn_sub_u32(&k, &curve->n, (uint32_t)i) == 0);
        CHECK(check_scalar(&k, &key, &g));
    }
    /* 2^i、2^i ± 1、n - 2^i、c·2^i - n：窗口边界与最高窗附近 */
    for (i = 8; i < bits - 1; i++) {
        Bn p2, t;

        bn_set_u32(&p2, 1);
        for (j = 0; j < i; j++)
            bn_add(&p2, &p2, &p2);
        CHECK(check_scalar(&p2, &key, &g));
        bn_add(&k, &p2, &one);
        CHECK(check_scalar(&k, &key, &g));
        bn_sub(&k, &p2, &one);
        CHECK(check_scalar(&k, &key, &g));
        bn_sub(&k, &curve->n, &p2);
        CHECK(check_scalar(&k, &key, &g));
        if (i >= bits - 8) {
            bn_copy(&t, &p2);
            for (j = 0; j < 130; j++) {
                if (bn_cmp(&t, &curve->n) > 0) {
                    bn_sub(&k, &t, &curve->n);
                    if (bn_cmp(&k, &curve->n) < 0)
                        CHECK(check_scalar(&k, &key, &g));
                }
                bn_add(&t, &t, &p2);
            }
        }
    }
    for (i = 0; i < 200; i++) {
        CHECK_OK(bn_random_below(&k, &curve->n));
        if (!bn_is_zero(&k))
            CHECK(check_scalar(&k, &key, &g));
    }

    /* 超范围标量：约减后相同；k = n 得无穷远，不能返回一个点 */
    {
        EccPoint a, b;

        CHECK_OK(bn_random_below(&k, &curve->n));
        CHECK_OK(ecc_point_mul_g(&a, &k, curve));
        bn_add(&k, &k, &curve->n);
        CHECK_OK(ecc_point_mul_g(&b, &k, curve));
        CHECK(same_point(&a, &b));
        CHECK(ecc_point_mul_g(&a, &curve->n, curve) != CryptoOK);
        CHECK(ecc_point_mul(&a, &curve->n, &key.pub, curve) != CryptoOK);
    }
    ecc_key_clear(&key);
}

TEST(ecc_ct, scalar_mul_matches_vartime)
{
    size_t i;

    for (i = 0; i < sizeof(CURVES) / sizeof(CURVES[0]); i++)
        run_curve(CURVES[i]);
}

TEST(ecc_ct, scalar_mul_matches_vartime_soft)
{
    size_t i;

    cl_cpu_features_override(1, 0);
    for (i = 0; i < sizeof(CURVES) / sizeof(CURVES[0]); i++)
        run_curve(CURVES[i]);
    cl_cpu_features_override(0, 0);
}

TEST(ecc_ct, select)
{
    static const size_t items[] = {64, 96, 144};
    uint8_t tab[32 * 144], out[144 + 1];
    size_t s, i;
    uint32_t idx;
    int soft;

    for (i = 0; i < sizeof(tab); i++)
        tab[i] = (uint8_t)(i * 167u + (i >> 8));
    for (soft = 0; soft < 2; soft++) {
        cl_cpu_features_override(soft, 0);
        for (s = 0; s < 3; s++) {
            for (idx = 0; idx < 32; idx++) {
                memset(out, 0xA5, sizeof(out));
                cl_ct_select(out, tab, items[s], 32, idx);
                CHECK(memcmp(out, tab + idx * items[s], items[s]) == 0);
                CHECK(out[items[s]] == 0xA5);
            }
        }
        cl_cpu_features_override(0, 0);
    }
}

TEST(ecc_ct, bn_mod_arith)
{
    size_t c;
    int i;

    for (c = 0; c < sizeof(CURVES) / sizeof(CURVES[0]); c++) {
        const EccCurve *curve = ecc_curve_by_algorithm(CURVES[c]);
        Bn a, b, r, ref, nm1;

        CHECK(curve != NULL);
        CHECK(bn_sub_u32(&nm1, &curve->n, 1) == 0);
        for (i = 0; i < 300; i++) {
            CHECK_OK(bn_random_below(&a, &curve->n));
            CHECK_OK(bn_random_below(&b, &curve->n));
            if (i % 5 == 1)
                bn_init(&a);
            if (i % 5 == 2)
                bn_copy(&b, &a);
            if (i % 5 == 3)
                bn_sub(&b, &curve->n, &a); /* a + b = n */
            if (i % 5 == 4) {
                bn_copy(&a, &nm1);
                bn_copy(&b, &nm1);
            }
            if (bn_cmp(&b, &curve->n) >= 0)
                continue;
            bn_add_mod(&ref, &a, &b, &curve->n);
            bn_ct_add_mod(&r, &a, &b, &curve->n);
            CHECK(bn_cmp(&r, &ref) == 0);
            bn_sub_mod(&ref, &a, &b, &curve->n);
            bn_ct_sub_mod(&r, &a, &b, &curve->n);
            CHECK(bn_cmp(&r, &ref) == 0);
            CHECK(bn_ct_lt(&a, &b) == (bn_cmp(&a, &b) < 0));
        }
        CHECK(!bn_ct_lt(&curve->n, &curve->n));
        CHECK(bn_ct_lt(&nm1, &curve->n));
    }
}
