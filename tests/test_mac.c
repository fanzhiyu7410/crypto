#include "test_framework.h"
#include "test_util.h"

#include <string.h>

TEST(mac, hmac_rfc4231)
{
    uint8_t key[32];
    uint8_t expected[64];
    uint8_t actual[64];
    size_t expected_len = 0;
    size_t actual_len = 0;

    /* 用例 1: key = 0x0b * 20, data = "Hi There" */
    memset(key, 0x0b, 20);

    CHECK_OK(tu_hex_decode(
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_hmac(DigestSHA256, key, 20, "Hi There", 8, actual,
                         sizeof(actual), &actual_len));
    CHECK_SIZE(actual_len, 32);
    CHECK_BUF(expected, actual, 32);

    CHECK_OK(tu_hex_decode(
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_hmac(DigestSHA512, key, 20, "Hi There", 8, actual,
                         sizeof(actual), &actual_len));
    CHECK_SIZE(actual_len, 64);
    CHECK_BUF(expected, actual, 64);

    CHECK_OK(tu_hex_decode("b617318655057264e28bc0b6fb378c8ef146be00",
                           expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_hmac(DigestSHA1, key, 20, "Hi There", 8, actual,
                         sizeof(actual), &actual_len));
    CHECK_SIZE(actual_len, 20);
    CHECK_BUF(expected, actual, 20);

    /* 用例 2: key = "Jefe" */
    CHECK_OK(tu_hex_decode(
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_hmac(DigestSHA256, "Jefe", 4,
                         "what do ya want for nothing?", 28, actual,
                         sizeof(actual), &actual_len));
    CHECK_SIZE(actual_len, 32);
    CHECK_BUF(expected, actual, 32);
}

TEST(mac, hmac_invalid)
{
    uint8_t out[64];

    CHECK_ERR(crypto_hmac(DigestNone, "k", 1, "d", 1, out, sizeof(out), NULL),
              CryptoErrParam);
    CHECK_ERR(crypto_hmac(DigestSHA256, NULL, 1, "d", 1, out, sizeof(out), NULL),
              CryptoErrParam);
    CHECK_ERR(crypto_hmac(DigestSHA256, "k", 1, "d", 1, NULL, sizeof(out), NULL),
              CryptoErrParam);
}

TEST(mac, pbkdf2_rfc6070)
{
    uint8_t expected[96];
    uint8_t actual[96];
    size_t expected_len = 0;

    CHECK_OK(tu_hex_decode("0c60c80f961f0e71f3a9b524af6012062fe037a6",
                           expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_pbkdf2(DigestSHA1, "password", 8, "salt", 4, 1, actual, 20));
    CHECK_BUF(expected, actual, 20);

    CHECK_OK(tu_hex_decode("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
                           expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_pbkdf2(DigestSHA1, "password", 8, "salt", 4, 2, actual, 20));
    CHECK_BUF(expected, actual, 20);

    CHECK_OK(tu_hex_decode("4b007901b765489abead49d926f721d065a429c1",
                           expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_pbkdf2(DigestSHA1, "password", 8, "salt", 4, 4096,
                           actual, 20));
    CHECK_BUF(expected, actual, 20);

    /* PBKDF2-HMAC-SHA256: P=passwd, S=salt, c=1, dkLen=64 */
    CHECK_OK(tu_hex_decode(
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
        expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_pbkdf2(DigestSHA256, "passwd", 6, "salt", 4, 1,
                           actual, 64));
    CHECK_BUF(expected, actual, 64);
}

TEST(mac, pbkdf2_invalid)
{
    uint8_t out[16];

    CHECK_ERR(crypto_pbkdf2(DigestSHA1, "p", 1, "s", 1, 0, out, sizeof(out)),
              CryptoErrParam);
    CHECK_ERR(crypto_pbkdf2(DigestNone, "p", 1, "s", 1, 1, out, sizeof(out)),
              CryptoErrParam);
    CHECK_ERR(crypto_pbkdf2(DigestSHA1, "p", 1, "s", 1, 1, NULL, sizeof(out)),
              CryptoErrParam);
    CHECK_ERR(crypto_pbkdf2(DigestSHA1, "p", 1, "s", 1, 1, out, 0),
              CryptoErrParam);
}

TEST(mac, hkdf_rfc5869)
{
    uint8_t ikm[80];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t salt80[80];
    uint8_t info80[80];
    uint8_t expected[82];
    uint8_t actual[82];
    size_t len = 0;
    size_t i;

    /* 用例 1 */
    memset(ikm, 0x0b, 22);
    CHECK_OK(tu_hex_decode("000102030405060708090a0b0c", salt, sizeof(salt), &len));
    CHECK_SIZE(len, 13);
    CHECK_OK(tu_hex_decode("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info), &len));
    CHECK_SIZE(len, 10);
    CHECK_OK(tu_hex_decode(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865",
        expected, sizeof(expected), &len));
    CHECK_SIZE(len, 42);

    memset(actual, 0, sizeof(actual));
    CHECK_OK(crypto_hkdf(DigestSHA256, ikm, 22, salt, 13, info, 10,
                         actual, 42));
    CHECK_BUF(expected, actual, 42);

    /* 用例 2: 80 字节 IKM / salt / info */
    for (i = 0; i < 80; i++)
        ikm[i] = (uint8_t)i;
    for (i = 0; i < 80; i++) {
        salt80[i] = (uint8_t)(0x60 + i);
        info80[i] = (uint8_t)(0xb0 + i);
    }
    CHECK_OK(tu_hex_decode(
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87",
        expected, sizeof(expected), &len));
    CHECK_SIZE(len, 82);

    memset(actual, 0, sizeof(actual));
    CHECK_OK(crypto_hkdf(DigestSHA256, ikm, 80, salt80, 80, info80, 80,
                         actual, 82));
    CHECK_BUF(expected, actual, 82);

    /* 用例 3: 空 salt / 空 info, 默认盐为 HashLen 个 0 */
    memset(ikm, 0x0b, 22);
    CHECK_OK(tu_hex_decode(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8",
        expected, sizeof(expected), &len));
    CHECK_SIZE(len, 42);
    memset(actual, 0, sizeof(actual));
    CHECK_OK(crypto_hkdf(DigestSHA256, ikm, 22, NULL, 0, NULL, 0,
                         actual, 42));
    CHECK_BUF(expected, actual, 42);
}

TEST(mac, hkdf_invalid)
{
    uint8_t out[16];

    CHECK_ERR(crypto_hkdf(DigestNone, "i", 1, NULL, 0, NULL, 0, out, 16),
              CryptoErrParam);
    CHECK_ERR(crypto_hkdf(DigestSHA256, "i", 1, NULL, 0, NULL, 0, out, 0),
              CryptoErrParam);
    CHECK_ERR(crypto_hkdf(DigestSHA256, "i", 1, NULL, 0, NULL, 0, NULL, 16),
              CryptoErrParam);
}

/* 按定义用 HMAC 逐轮重算，覆盖口令长于分组、多输出块 */
TEST(mac, pbkdf2_matches_hmac)
{
    static const DigestAlgorithm algs[] = { DigestSHA256, DigestSHA512, DigestSM3,
                                            DigestSHA3_256 };
    uint8_t pw[200], salt[8] = { 1, 2, 3, 4, 0, 0, 0, 0 };
    size_t a, plen, i, k, n, hl;

    for (i = 0; i < sizeof(pw); i++)
        pw[i] = (uint8_t)(i * 7u + 1u);
    for (a = 0; a < sizeof(algs) / sizeof(algs[0]); a++) {
        hl = crypto_digest_size(algs[a]);
        for (plen = 1; plen <= sizeof(pw); plen += 33) {
            uint8_t got[128], u[64], t[64];

            CHECK_OK(crypto_pbkdf2(algs[a], pw, plen, salt, 4, 5, got, 2 * hl));
            for (k = 0; k < 2; k++) {
                int r;

                salt[7] = (uint8_t)(k + 1);
                CHECK_OK(crypto_hmac(algs[a], pw, plen, salt, 8, u, sizeof(u), &n));
                memcpy(t, u, hl);
                for (r = 1; r < 5; r++) {
                    CHECK_OK(crypto_hmac(algs[a], pw, plen, u, hl, u, sizeof(u), &n));
                    for (i = 0; i < hl; i++)
                        t[i] ^= u[i];
                }
                CHECK_BUF(t, got + k * hl, hl);
            }
        }
    }
}
