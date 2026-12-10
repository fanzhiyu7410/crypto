#include "test_framework.h"
#include "test_util.h"

#include "bignum/bignum.h"

#include <string.h>

static int parse_bn(Bn *a, const char *hex)
{
    uint8_t buf[BN_LIMBS * 4];
    size_t len = 0;

    if (tu_hex_decode(hex, buf, sizeof(buf), &len) != 0)
        return -1;
    return bn_from_bytes(a, buf, len);
}

static int bn_equals_hex(const Bn *a, const char *hex)
{
    Bn b;
    if (parse_bn(&b, hex) != 0)
        return 0;
    return bn_cmp(a, &b) == 0;
}

TEST(bignum, bytes_roundtrip)
{
    static const char *hex =
        "0123456789abcdeffedcba9876543210"
        "00112233445566778899aabbccddeeff";
    Bn a;
    Bn b;
    uint8_t expected[32];
    uint8_t buf[32];
    size_t len = 0;

    CHECK_OK(parse_bn(&a, hex));
    CHECK_SIZE(bn_byte_len(&a), 32);
    /* 首字节 0x01, 位长应为 31*8 + 1 */
    CHECK_SIZE(bn_bitlen(&a), 249);

    CHECK_OK(tu_hex_decode(hex, expected, sizeof(expected), &len));
    CHECK_SIZE(len, 32);
    CHECK(bn_to_bytes(&a, buf, sizeof(buf)) == 0);
    CHECK_BUF(expected, buf, 32);

    /* 从字节回读后数值不变 */
    CHECK(bn_from_bytes(&b, buf, sizeof(buf)) == 0);
    CHECK(bn_cmp(&a, &b) == 0);
}

TEST(bignum, add_sub_mul)
{
    Bn a, b, r;
    uint8_t buf[64];

    CHECK_OK(parse_bn(&a, "ffffffffffffffffffffffffffffffff"));
    CHECK_OK(parse_bn(&b, "00000000000000000000000000000001"));

    /* 进位写入新 limb 时返回 0; 仅当无法装入 BN_LIMBS 才返回 1 */
    CHECK(bn_add(&r, &a, &b) == 0);
    CHECK(bn_equals_hex(&r, "100000000000000000000000000000000"));

    CHECK(bn_sub(&r, &r, &b) == 0);
    CHECK(bn_equals_hex(&r, "ffffffffffffffffffffffffffffffff"));

    /* (2^127-1)^2 */
    CHECK_OK(parse_bn(&a, "7fffffffffffffffffffffffffffffff"));
    CHECK(bn_mul(&r, &a, &a) == 0);
    CHECK(bn_equals_hex(
        &r, "3fffffffffffffffffffffffffffffff00000000000000000000000000000001"));

    CHECK(bn_to_bytes(&r, buf, 32) == 0);
}

TEST(bignum, div_mod_u32)
{
    Bn a, q;
    uint32_t rem = 0;

    CHECK_OK(parse_bn(&a, "fedcba987654321fedcba987654321"));
    CHECK(bn_mod_u32(&a, 0x10001) == 65264);
    bn_div_u32(&q, &rem, &a, 0x10001);
    CHECK_SIZE(rem, 65264);
    CHECK(bn_equals_hex(&q, "fedbbbbcba9777887643334431"));

    CHECK(bn_mod_u32(&a, 3) == 0); /* 数字和为 3 的倍数 */
}

TEST(bignum, add_mod_sub_mod)
{
    Bn m, a, b, r;

    CHECK_OK(parse_bn(&m, "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"));
    CHECK_OK(parse_bn(&a, "aaaa0000111122223333444455556666777788889999aaaabbbbccccddddeeee"));
    CHECK_OK(parse_bn(&b, "0123456789abcdeffedcba98765432100123456789abcdeffedcba9876543210"));

    bn_add_mod(&r, &a, &b, &m);
    CHECK(bn_cmp(&r, &m) < 0);

    /* (a + b) - b == a */
    {
        Bn t;
        bn_sub_mod(&t, &r, &b, &m);
        CHECK(bn_cmp(&t, &a) == 0);
    }

    /* a - b mod m */
    bn_sub_mod(&r, &a, &b, &m);
    CHECK(bn_cmp(&r, &m) < 0);
    {
        Bn t;
        bn_add_mod(&t, &r, &b, &m);
        CHECK(bn_cmp(&t, &a) == 0);
    }
}

TEST(bignum, mod_exp_kat)
{
    Bn base, exp, mod, r;

    CHECK_OK(parse_bn(&base, "0123456789abcdef"));
    CHECK_OK(parse_bn(&exp, "fedcba987654321"));
    CHECK_OK(parse_bn(&mod,
                      "ffffffff000000010000000000000000"
                      "00000000ffffffffffffffffffffffff"));

    CHECK_OK(bn_mod_exp(&r, &base, &exp, &mod));
    CHECK(bn_equals_hex(&r, "b0905a9d3146fe2af6471bb353828fbf"
                            "8113ee1ad7c9dec5ec4170325eee12b"));

    /* 指数为 0 / 1 */
    bn_init(&exp);
    CHECK_OK(bn_mod_exp(&r, &base, &exp, &mod));
    CHECK(bn_equals_hex(&r, "1"));

    bn_set_u32(&exp, 1);
    CHECK_OK(bn_mod_exp(&r, &base, &exp, &mod));
    CHECK(bn_equals_hex(&r, "123456789abcdef"));

    /* 费马小定理: a^(p-1) = 1 (mod p) */
    {
        Bn p, a, e;

        bn_set_u32(&p, 65537);
        bn_set_u32(&a, 12345);
        bn_set_u32(&e, 65536);
        CHECK_OK(bn_mod_exp(&r, &a, &e, &p));
        CHECK(bn_is_one(&r));
    }

    /* 教科书 RSA: n=3233, e=17, d=2753, m=65 => c=2790 => m */
    {
        Bn n, e, d, m, c, expect;

        bn_set_u32(&n, 3233);
        bn_set_u32(&e, 17);
        bn_set_u32(&d, 2753);
        bn_set_u32(&m, 65);
        bn_set_u32(&expect, 2790);

        CHECK_OK(bn_mod_exp(&c, &m, &e, &n));
        CHECK(bn_cmp(&c, &expect) == 0);
        CHECK_OK(bn_mod_exp(&r, &c, &d, &n));
        CHECK(bn_cmp(&r, &m) == 0);
    }
}

TEST(bignum, is_prime)
{
    Bn n;
    int prime = 0;

    CHECK_OK(parse_bn(&n, "7fffffffffffffffffffffffffffffff"));
    CHECK_OK(bn_is_prime(&n, 16, &prime));
    CHECK(prime == 1);

    CHECK_OK(parse_bn(&n, "ffffffffffffffffffffffffffffffff"));
    CHECK_OK(bn_is_prime(&n, 16, &prime));
    CHECK(prime == 0);

    bn_set_u32(&n, 2);
    CHECK_OK(bn_is_prime(&n, 8, &prime));
    CHECK(prime == 1);

    bn_set_u32(&n, 1);
    CHECK_OK(bn_is_prime(&n, 8, &prime));
    CHECK(prime == 0);

    bn_set_u32(&n, 65537);
    CHECK_OK(bn_is_prime(&n, 8, &prime));
    CHECK(prime == 1);

    bn_set_u32(&n, 65539);
    CHECK_OK(bn_is_prime(&n, 8, &prime));
    CHECK(prime == 1);

    bn_set_u32(&n, 65537u * 3u);
    CHECK_OK(bn_is_prime(&n, 8, &prime));
    CHECK(prime == 0);
}

TEST(bignum, random_prime)
{
    Bn p;
    int prime = 0;

    CHECK_OK(bn_random_prime(&p, 256, 16));
    CHECK_SIZE(bn_bitlen(&p), 256);
    CHECK_OK(bn_is_prime(&p, 16, &prime));
    CHECK(prime == 1);

    CHECK_OK(bn_random_prime(&p, 512, 16));
    CHECK_SIZE(bn_bitlen(&p), 512);
    CHECK_OK(bn_is_prime(&p, 16, &prime));
    CHECK(prime == 1);
}

TEST(bignum, random_below)
{
    Bn m, r;
    int i;

    CHECK_OK(parse_bn(&m, "ffffffff000000010000000000000000"
                          "00000000ffffffffffffffffffffffff"));
    for (i = 0; i < 32; i++) {
        CHECK_OK(bn_random_below(&r, &m));
        CHECK(bn_cmp(&r, &m) < 0);
    }
}

/* 2048 位模幂, 覆盖 64 limb 的 Montgomery 路径 */
TEST(bignum, mod_exp_large)
{
    Bn m, b, e, r;
    uint8_t mbuf[256];

    /* m = 2^2048 - 159 = 0xff...ff61 */
    memset(mbuf, 0xff, sizeof(mbuf));
    mbuf[sizeof(mbuf) - 1] = 0x61;
    CHECK(bn_from_bytes(&m, mbuf, sizeof(mbuf)) == 0);
    CHECK_SIZE(bn_bitlen(&m), 2048);

    bn_set_u32(&b, 0xdeadbeefu);
    bn_set_u32(&e, 0x10001u);

    CHECK_OK(bn_mod_exp(&r, &b, &e, &m));
    CHECK(bn_equals_hex(
        &r,
        "c3820ee6c7f084274a66b2b911e2b70fd3ef853c1578beee20a779b2592e826f"
        "848197a09d66f98dcb2cb02fc448a46c17868e4c12035883653b6df2e435ed0e"
        "61a8f7b3d4ed9065cea3a8356314a6f67891a3025423ec563607863d38d3e959"
        "50cb468ce82fff72c3c2f6b079372d78b7e58c70efc3f4123a6af6227fd666c8"
        "94d41d0f4748895360dbb0b0d484900161d7356c0b5e4c7937cbd0dac1c90d4d"
        "04d48ea3e2f8f74067d6c755d3907df10d21aba312edf6f426e7e637077b2de1"
        "b45d5bc0c74a534b408da8364fbe9c005c6ebc4e302d120f4b5f4764e94b090d"
        "6669fadc01d6ac48d28e59045f3a6ba4a482095d9120b94180f52e9caefd136b"));
}
