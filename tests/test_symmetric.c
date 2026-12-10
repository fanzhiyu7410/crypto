#include "test_framework.h"
#include "test_util.h"

#include <string.h>

static int decode(const char *hex, uint8_t *buf, size_t cap, size_t *len)
{
    return tu_hex_decode(hex, buf, cap, len);
}

TEST(symmetric, sizes)
{
    CHECK_SIZE(crypto_cipher_block_size(SymmetricAES128), 16);
    CHECK_SIZE(crypto_cipher_block_size(SymmetricAES256), 16);
    CHECK_SIZE(crypto_cipher_block_size(SymmetricSM4), 16);
    CHECK_SIZE(crypto_cipher_key_size(SymmetricAES128), 16);
    CHECK_SIZE(crypto_cipher_key_size(SymmetricAES192), 24);
    CHECK_SIZE(crypto_cipher_key_size(SymmetricAES256), 32);
    CHECK_SIZE(crypto_cipher_key_size(SymmetricSM4), 16);
    CHECK_SIZE(crypto_cipher_block_size(SymmetricNone), 0);
    CHECK_SIZE(crypto_cipher_key_size(SymmetricNone), 0);
}

TEST(symmetric, aes_ecb_kat)
{
    static const struct {
        SymmetricAlgorithm algo;
        const char *key;
        const char *plain;
        const char *cipher;
    } cases[] = {
        { SymmetricAES128,
          "000102030405060708090a0b0c0d0e0f",
          "00112233445566778899aabbccddeeff",
          "69c4e0d86a7b0430d8cdb78070b4c55a" },
        { SymmetricAES192,
          "000102030405060708090a0b0c0d0e0f1011121314151617",
          "00112233445566778899aabbccddeeff",
          "dda97ca4864cdfe06eaf70a0ec0d7191" },
        { SymmetricAES256,
          "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
          "00112233445566778899aabbccddeeff",
          "8ea2b7ca516745bfeafc49904b496089" },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CipherParams params;
        uint8_t key[32];
        uint8_t plain[16];
        uint8_t expected[16];
        uint8_t out[32];
        size_t key_len = 0, plain_len = 0, expected_len = 0, out_len = 0;

        crypto_cipher_params_init(&params);
        params.mode = CipherModeECB;
        params.padding = PaddingNone;

        CHECK_OK(decode(cases[i].key, key, sizeof(key), &key_len));
        CHECK_OK(decode(cases[i].plain, plain, sizeof(plain), &plain_len));
        CHECK_OK(decode(cases[i].cipher, expected, sizeof(expected),
                        &expected_len));

        CHECK_OK(crypto_cipher_encrypt(cases[i].algo, &params, key, key_len,
                                       plain, plain_len, out, sizeof(out),
                                       &out_len, NULL, 0, NULL));
        CHECK_SIZE(out_len, expected_len);
        CHECK_BUF(expected, out, expected_len);

        CHECK_OK(crypto_cipher_decrypt(cases[i].algo, &params, key, key_len,
                                       out, out_len, out, sizeof(out),
                                       &out_len, NULL, 0));
        CHECK_SIZE(out_len, plain_len);
        CHECK_BUF(plain, out, plain_len);
    }
}

TEST(symmetric, aes_cbc_kat)
{
    static const char *key_hex = "2b7e151628aed2a6abf7158809cf4f3c";
    static const char *iv_hex = "000102030405060708090a0b0c0d0e0f";
    static const char *plain_hex =
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710";
    static const char *cipher_hex =
        "7649abac8119b246cee98e9b12e9197d"
        "5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e22229516"
        "3ff1caa1681fac09120eca307586e1a7";
    CipherParams params;
    uint8_t key[16], iv[16], plain[64], expected[64], out[64];
    size_t key_len = 0, iv_len = 0, plain_len = 0, expected_len = 0;
    size_t out_len = 0;

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCBC;
    params.padding = PaddingNone;
    params.iv = iv;
    params.iv_len = 16;

    CHECK_OK(decode(key_hex, key, sizeof(key), &key_len));
    CHECK_OK(decode(iv_hex, iv, sizeof(iv), &iv_len));
    CHECK_OK(decode(plain_hex, plain, sizeof(plain), &plain_len));
    CHECK_OK(decode(cipher_hex, expected, sizeof(expected), &expected_len));

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, key_len,
                                   plain, plain_len, out, sizeof(out),
                                   &out_len, NULL, 0, NULL));
    CHECK_SIZE(out_len, expected_len);
    CHECK_BUF(expected, out, expected_len);

    CHECK_OK(crypto_cipher_decrypt(SymmetricAES128, &params, key, key_len,
                                   out, out_len, out, sizeof(out),
                                   &out_len, NULL, 0));
    CHECK_SIZE(out_len, plain_len);
    CHECK_BUF(plain, out, plain_len);
}

TEST(symmetric, aes_ctr_kat)
{
    static const char *key_hex = "2b7e151628aed2a6abf7158809cf4f3c";
    static const char *iv_hex = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    static const char *plain_hex =
        "6bc1bee22e409f96e93d7e117393172a"
        "ae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52ef"
        "f69f2445df4f9b17ad2b417be66c3710";
    static const char *cipher_hex =
        "874d6191b620e3261bef6864990db6ce"
        "9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab"
        "1e031dda2fbe03d1792170a0f3009cee";
    CipherParams params;
    uint8_t key[16], iv[16], plain[64], expected[64], out[64];
    size_t key_len = 0, iv_len = 0, plain_len = 0, expected_len = 0;
    size_t out_len = 0;

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCTR;
    params.padding = PaddingNone;
    params.iv = iv;
    params.iv_len = 16;

    CHECK_OK(decode(key_hex, key, sizeof(key), &key_len));
    CHECK_OK(decode(iv_hex, iv, sizeof(iv), &iv_len));
    CHECK_OK(decode(plain_hex, plain, sizeof(plain), &plain_len));
    CHECK_OK(decode(cipher_hex, expected, sizeof(expected), &expected_len));

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, key_len,
                                   plain, plain_len, out, sizeof(out),
                                   &out_len, NULL, 0, NULL));
    CHECK_SIZE(out_len, expected_len);
    CHECK_BUF(expected, out, expected_len);

    CHECK_OK(crypto_cipher_decrypt(SymmetricAES128, &params, key, key_len,
                                   out, out_len, out, sizeof(out),
                                   &out_len, NULL, 0));
    CHECK_SIZE(out_len, plain_len);
    CHECK_BUF(plain, out, plain_len);
}

TEST(symmetric, sm4_ecb_cbc_kat)
{
    static const char *key_hex = "0123456789abcdeffedcba9876543210";
    CipherParams params;
    uint8_t key[16];
    uint8_t plain[32];
    uint8_t expected[32];
    uint8_t out[48];
    size_t key_len = 0, plain_len = 0, expected_len = 0, out_len = 0;
    uint8_t iv[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };

    CHECK_OK(decode(key_hex, key, sizeof(key), &key_len));
    CHECK_OK(decode("0123456789abcdeffedcba9876543210", plain, sizeof(plain),
                    &plain_len));
    CHECK_OK(decode("681edf34d206965e86b3e94f536e4246", expected,
                    sizeof(expected), &expected_len));

    /* SM4-ECB 单块 */
    crypto_cipher_params_init(&params);
    params.mode = CipherModeECB;
    params.padding = PaddingNone;
    CHECK_OK(crypto_cipher_encrypt(SymmetricSM4, &params, key, key_len,
                                   plain, 16, out, sizeof(out), &out_len,
                                   NULL, 0, NULL));
    CHECK_SIZE(out_len, 16);
    CHECK_BUF(expected, out, 16);

    /* SM4-CBC 两块 */
    crypto_cipher_params_init(&params);
    params.mode = CipherModeCBC;
    params.padding = PaddingNone;
    params.iv = iv;
    params.iv_len = sizeof(iv);
    CHECK_OK(decode(
        "00112233445566778899aabbccddeeff"
        "11223344556677889900aabbccddeeff",
        plain, sizeof(plain), &plain_len));
    CHECK_OK(decode(
        "4691e99a3261b6144f6aa68bea48dbbd"
        "12bdc0efeec0bad6d0e406e9a2e56871",
        expected, sizeof(expected), &expected_len));
    CHECK_OK(crypto_cipher_encrypt(SymmetricSM4, &params, key, key_len,
                                   plain, plain_len, out, sizeof(out),
                                   &out_len, NULL, 0, NULL));
    CHECK_SIZE(out_len, expected_len);
    CHECK_BUF(expected, out, expected_len);

    CHECK_OK(crypto_cipher_decrypt(SymmetricSM4, &params, key, key_len,
                                   out, out_len, out, sizeof(out), &out_len,
                                   NULL, 0));
    CHECK_SIZE(out_len, plain_len);
    CHECK_BUF(plain, out, plain_len);
}

TEST(symmetric, pkcs7_padding)
{
    static const char *key_hex = "2b7e151628aed2a6abf7158809cf4f3c";
    static const char *iv_hex = "000102030405060708090a0b0c0d0e0f";
    static const char *plain_hex = "00112233445566778899aabbccddeeff";
    static const char *cipher_hex =
        "b577ed00e35432951e2f6e82cbe27177"
        "79d78c148f2828086e83a6ba1890a63c";
    CipherParams params;
    uint8_t key[16], iv[16], plain[16], expected[32], out[64];
    size_t key_len = 0, iv_len = 0, plain_len = 0, expected_len = 0;
    size_t out_len = 0;

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCBC;
    params.iv = iv;
    params.iv_len = 16;

    CHECK_OK(decode(key_hex, key, sizeof(key), &key_len));
    CHECK_OK(decode(iv_hex, iv, sizeof(iv), &iv_len));
    CHECK_OK(decode(plain_hex, plain, sizeof(plain), &plain_len));
    CHECK_OK(decode(cipher_hex, expected, sizeof(expected), &expected_len));

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, key_len,
                                   plain, plain_len, out, sizeof(out),
                                   &out_len, NULL, 0, NULL));
    CHECK_SIZE(out_len, expected_len);
    CHECK_BUF(expected, out, expected_len);

    CHECK_OK(crypto_cipher_decrypt(SymmetricAES128, &params, key, key_len,
                                   out, out_len, out, sizeof(out), &out_len,
                                   NULL, 0));
    CHECK_SIZE(out_len, plain_len);
    CHECK_BUF(plain, out, plain_len);
}

TEST(symmetric, cbc_roundtrip_lengths)
{
    CipherParams params;
    uint8_t key[32];
    uint8_t iv[16];
    uint8_t plain[128];
    uint8_t cipher[160];
    size_t len;

    memset(key, 0x42, sizeof(key));
    memset(iv, 0x24, sizeof(iv));
    for (len = 0; len < sizeof(plain); len++)
        plain[len] = (uint8_t)len;

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCBC;
    params.iv = iv;
    params.iv_len = sizeof(iv);

    for (len = 0; len <= sizeof(plain); len++) {
        size_t cipher_len = 0;
        size_t plain_len = 0;

        CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                       plain, len, cipher, sizeof(cipher),
                                       &cipher_len, NULL, 0, NULL));
        CHECK(cipher_len >= len);
        CHECK(cipher_len % 16 == 0);

        CHECK_OK(crypto_cipher_decrypt(SymmetricAES128, &params, key, 16,
                                       cipher, cipher_len, cipher,
                                       sizeof(cipher), &plain_len, NULL, 0));
        CHECK_SIZE(plain_len, len);
        CHECK_BUF(plain, cipher, len);
    }
}

TEST(symmetric, ctr_roundtrip_inplace)
{
    CipherParams params;
    uint8_t key[32];
    uint8_t iv[16];
    uint8_t data[37];
    uint8_t original[37];
    size_t out_len = 0;
    size_t i;

    memset(key, 0x11, sizeof(key));
    memset(iv, 0x22, sizeof(iv));
    for (i = 0; i < sizeof(data); i++)
        data[i] = (uint8_t)(i * 7 + 1);
    memcpy(original, data, sizeof(data));

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCTR;
    params.iv = iv;
    params.iv_len = sizeof(iv);

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES256, &params, key, 32,
                                   data, sizeof(data), data, sizeof(data),
                                   &out_len, NULL, 0, NULL));
    CHECK_SIZE(out_len, sizeof(data));
    CHECK(memcmp(original, data, sizeof(data)) != 0);

    CHECK_OK(crypto_cipher_decrypt(SymmetricAES256, &params, key, 32,
                                   data, sizeof(data), data, sizeof(data),
                                   &out_len, NULL, 0));
    CHECK_SIZE(out_len, sizeof(data));
    CHECK_BUF(original, data, sizeof(data));
}

TEST(symmetric, key_bits_override)
{
    static const char *key_hex =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    static const char *plain_hex = "00112233445566778899aabbccddeeff";
    static const char *cipher_hex = "8ea2b7ca516745bfeafc49904b496089";
    CipherParams params;
    uint8_t key[32], plain[16], expected[16], out[32];
    size_t key_len = 0, plain_len = 0, expected_len = 0, out_len = 0;

    CHECK_OK(decode(key_hex, key, sizeof(key), &key_len));
    CHECK_OK(decode(plain_hex, plain, sizeof(plain), &plain_len));
    CHECK_OK(decode(cipher_hex, expected, sizeof(expected), &expected_len));

    /* 选择 AES128 枚举, 但通过 key_bits 显式指定 256 位 */
    crypto_cipher_params_init(&params);
    params.mode = CipherModeECB;
    params.padding = PaddingNone;
    params.key_bits = 256;

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, key_len,
                                   plain, plain_len, out, sizeof(out),
                                   &out_len, NULL, 0, NULL));
    CHECK_SIZE(out_len, expected_len);
    CHECK_BUF(expected, out, expected_len);
}

TEST(symmetric, aes_gcm_kat)
{
    static const struct {
        const char *key;
        const char *iv;
        const char *aad;
        const char *plain;
        const char *cipher;
        const char *tag;
    } cases[] = {
        /* NIST GCM 用例 1: 空明文 */
        { "00000000000000000000000000000000",
          "000000000000000000000000",
          NULL,
          NULL,
          NULL,
          "58e2fccefa7e3061367f1d57a4e7455a" },
        /* NIST GCM 用例 2: 单块全零 */
        { "00000000000000000000000000000000",
          "000000000000000000000000",
          NULL,
          "00000000000000000000000000000000",
          "0388dace60b6a392f328c2b971b2fe78",
          "ab6e47d42cec13bdf53a67b21257bddf" },
        /* NIST GCM 用例 3: 4 块明文 */
        { "feffe9928665731c6d6a8f9467308308",
          "cafebabefacedbaddecaf888",
          NULL,
          "d9313225f88406e5a55909c5aff5269a"
          "86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525"
          "b16aedf5aa0de657ba637b391aafd255",
          "42831ec2217774244b7221b784d0d49c"
          "e3aa212f2c02a4e035c17e2329aca12e"
          "21d514b25466931c7d8f6a5aac84aa05"
          "1ba30b396a0aac973d58e091473f5985",
          "4d5c2af327cd64a62cf35abd2ba6fab4" },
        /* NIST GCM 用例 4: 带 AAD 的 60 字节明文 */
        { "feffe9928665731c6d6a8f9467308308",
          "cafebabefacedbaddecaf888",
          "feedfacedeadbeeffeedfacedeadbeefabaddad2",
          "d9313225f88406e5a55909c5aff5269a"
          "86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525"
          "b16aedf5aa0de657ba637b39",
          "42831ec2217774244b7221b784d0d49c"
          "e3aa212f2c02a4e035c17e2329aca12e"
          "21d514b25466931c7d8f6a5aac84aa05"
          "1ba30b396a0aac973d58e091",
          "5bc94fbc3221a5db94fae95ae7121a47" },
        /* NIST GCM 用例 5: AES-256, 单块全零 */
        { "0000000000000000000000000000000000000000000000000000000000000000",
          "000000000000000000000000",
          NULL,
          "00000000000000000000000000000000",
          "cea7403d4d606b6e074ec5d3baf39d18",
          "d0d1c8a799996bf0265b98b5d48ab919" },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CipherParams params;
        SymmetricAlgorithm algo =
            (strlen(cases[i].key) == 64) ? SymmetricAES256 : SymmetricAES128;
        uint8_t key[32], iv[16], aad[32], plain[64];
        uint8_t expected[64], expected_tag[16], tag[16], tag_copy[16];
        uint8_t out[80], dec[80];
        size_t key_len = 0, iv_len = 0, aad_len = 0, plain_len = 0;
        size_t expected_len = 0, expected_tag_len = 0, tag_len = 0;
        size_t out_len = 0, dec_len = 0;

        memset(aad, 0, sizeof(aad));
        CHECK_OK(decode(cases[i].key, key, sizeof(key), &key_len));
        CHECK_OK(decode(cases[i].iv, iv, sizeof(iv), &iv_len));
        if (cases[i].aad != NULL)
            CHECK_OK(decode(cases[i].aad, aad, sizeof(aad), &aad_len));
        if (cases[i].plain != NULL)
            CHECK_OK(decode(cases[i].plain, plain, sizeof(plain), &plain_len));
        if (cases[i].cipher != NULL)
            CHECK_OK(decode(cases[i].cipher, expected, sizeof(expected),
                            &expected_len));
        CHECK_OK(decode(cases[i].tag, expected_tag, sizeof(expected_tag),
                        &expected_tag_len));
        CHECK_SIZE(expected_tag_len, 16);

        crypto_cipher_params_init(&params);
        params.mode = CipherModeGCM;
        params.iv = iv;
        params.iv_len = iv_len;
        params.aad = aad;
        params.aad_len = aad_len;

        memset(out, 0, sizeof(out));
        memset(tag, 0, sizeof(tag));
        CHECK_OK(crypto_cipher_encrypt(algo, &params, key, key_len,
                                       plain, plain_len, out, sizeof(out),
                                       &out_len, tag, sizeof(tag), &tag_len));
        CHECK_SIZE(out_len, plain_len);
        CHECK_SIZE(tag_len, expected_tag_len);
        CHECK_BUF(expected_tag, tag, expected_tag_len);
        if (plain_len > 0)
            CHECK_BUF(expected, out, expected_len);

        memcpy(tag_copy, tag, sizeof(tag_copy));
        memset(dec, 0, sizeof(dec));
        CHECK_OK(crypto_cipher_decrypt(algo, &params, key, key_len,
                                       out, out_len, dec, sizeof(dec),
                                       &dec_len, tag_copy, tag_len));
        CHECK_SIZE(dec_len, plain_len);
        if (plain_len > 0)
            CHECK_BUF(plain, dec, plain_len);

        /* tag 被篡改必须认证失败 */
        tag_copy[0] ^= 0x01;
        memset(dec, 0, sizeof(dec));
        CHECK_ERR(crypto_cipher_decrypt(algo, &params, key, key_len,
                                        out, out_len, dec, sizeof(dec),
                                        &dec_len, tag_copy, tag_len),
                  CryptoErrAuth);
    }
}

TEST(symmetric, gcm_aad_tamper)
{
    CipherParams params;
    uint8_t key[16] = { 0 };
    uint8_t iv[12] = { 0 };
    uint8_t aad[4] = { 1, 2, 3, 4 };
    uint8_t plain[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    uint8_t out[8];
    uint8_t tag[16];
    size_t out_len = 0, tag_len = 0;

    crypto_cipher_params_init(&params);
    params.mode = CipherModeGCM;
    params.iv = iv;
    params.iv_len = sizeof(iv);
    params.aad = aad;
    params.aad_len = sizeof(aad);

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                   plain, sizeof(plain), out, sizeof(out),
                                   &out_len, tag, sizeof(tag), &tag_len));
    CHECK_SIZE(tag_len, 16);

    aad[0] ^= 0xff;
    CHECK_ERR(crypto_cipher_decrypt(SymmetricAES128, &params, key, 16,
                                    out, out_len, out, sizeof(out), &out_len,
                                    tag, tag_len),
              CryptoErrAuth);
}

TEST(symmetric, invalid_params)
{
    CipherParams params;
    uint8_t key[32] = { 0 };
    uint8_t iv[16] = { 0 };
    uint8_t buf[64];
    uint8_t tag[16];
    size_t out_len = 0, tag_len = 0;

    crypto_cipher_params_init(&params);

    CHECK_ERR(crypto_cipher_encrypt(SymmetricNone, &params, key, 16,
                                    "x", 1, buf, sizeof(buf), &out_len,
                                    NULL, 0, NULL),
              CryptoErrParam);
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 15,
                                    "x", 1, buf, sizeof(buf), &out_len,
                                    NULL, 0, NULL),
              CryptoErrKey);
    CHECK_ERR(crypto_cipher_encrypt(SymmetricSM4, &params, key, 24,
                                    "x", 1, buf, sizeof(buf), &out_len,
                                    NULL, 0, NULL),
              CryptoErrKey);
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, NULL, 16,
                                    "x", 1, buf, sizeof(buf), &out_len,
                                    NULL, 0, NULL),
              CryptoErrParam);
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                    "x", 1, NULL, sizeof(buf), &out_len,
                                    NULL, 0, NULL),
              CryptoErrParam);

    /* CBC 缺少 IV */
    params.mode = CipherModeCBC;
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                    "0123456789abcdef", 16, buf, sizeof(buf),
                                    &out_len, NULL, 0, NULL),
              CryptoErrParam);

    /* CTR 缺少 IV */
    params.mode = CipherModeCTR;
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                    "0123456789abcdef", 16, buf, sizeof(buf),
                                    &out_len, NULL, 0, NULL),
              CryptoErrParam);

    /* ECB/PaddingNone 长度不是块大小倍数 */
    params.mode = CipherModeECB;
    params.padding = PaddingNone;
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                    "abc", 3, buf, sizeof(buf), &out_len,
                                    NULL, 0, NULL),
              CryptoErrSize);

    /* 输出缓冲区不足 */
    params.padding = PaddingPKCS7;
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                    "0123456789abcdef", 16, buf, 15,
                                    &out_len, NULL, 0, NULL),
              CryptoErrSize);

    /* GCM 缺少 tag 输出缓冲区 */
    params.mode = CipherModeGCM;
    params.iv = iv;
    params.iv_len = sizeof(iv);
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                    "0123456789abcdef", 16, buf, sizeof(buf),
                                    &out_len, NULL, 0, NULL),
              CryptoErrParam);

    /* GCM tag 长度非法 */
    CHECK_ERR(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                    "0123456789abcdef", 16, buf, sizeof(buf),
                                    &out_len, tag, 3, &tag_len),
              CryptoErrParam);

    /* 解密时 CBC 密文长度非整块 */
    params.mode = CipherModeCBC;
    params.padding = PaddingNone;
    CHECK_ERR(crypto_cipher_decrypt(SymmetricAES128, &params, key, 16,
                                    "abc", 3, buf, sizeof(buf), &out_len,
                                    NULL, 0),
              CryptoErrSize);
}

TEST(symmetric, padding_error)
{    CipherParams params;
    uint8_t key[16] = { 0 };
    uint8_t iv[16] = { 0 };
    uint8_t cipher[16];
    uint8_t out[16];
    size_t out_len = 0;

    memset(cipher, 0xAA, sizeof(cipher));
    memset(cipher + 15, 0x11, 1); /* 非法填充字节 */

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCBC;
    params.iv = iv;
    params.iv_len = sizeof(iv);
    params.padding = PaddingNone;

    /* 先用 PaddingNone 构造一个"密文", 再用 PKCS7 解密必然填充错误 */
    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16,
                                   cipher, 16, cipher, sizeof(cipher),
                                   &out_len, NULL, 0, NULL));
    params.padding = PaddingPKCS7;
    CHECK_ERR(crypto_cipher_decrypt(SymmetricAES128, &params, key, 16,
                                    cipher, 16, out, sizeof(out), &out_len,
                                    NULL, 0),
              CryptoErrPadding);
}

/*
 * 与 openssl 命令行双向互通:
 *   1. 同一密钥/IV/明文, 本库密文与 openssl enc 密文逐字节一致;
 *   2. 本库密文可被 openssl enc -d 正确解密。
 * 统一使用 -nopad, 避免 openssl 默认填充干扰。
 */
TEST(symmetric, openssl_interop)
{
    static const struct {
        const char *cipher;
        SymmetricAlgorithm algo;
        CipherMode mode;
        size_t key_len;
        size_t iv_len;
        size_t data_len;
    } cases[] = {
        { "aes-128-cbc", SymmetricAES128, CipherModeCBC, 16, 16, 64 },
        { "aes-192-ecb", SymmetricAES192, CipherModeECB, 24, 0, 32 },
        { "aes-256-ctr", SymmetricAES256, CipherModeCTR, 32, 16, 37 },
        { "sm4-cbc", SymmetricSM4, CipherModeCBC, 16, 16, 48 },
        { "sm4-ecb", SymmetricSM4, CipherModeECB, 16, 0, 32 },
    };
    char in_path[1024], ours_path[1024], ossl_path[1024], dec_path[1024];
    size_t c;

    if (!tu_has_openssl())
        TEST_SKIP("未找到 openssl 命令行");

    for (c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        CipherParams params;
        uint8_t key[32];
        uint8_t iv[16];
        uint8_t data[64];
        uint8_t ours[96];
        char key_hex[65];
        char iv_hex[33];
        char cmd[4096];
        size_t ours_len = 0;
        size_t i;

        for (i = 0; i < sizeof(key); i++)
            key[i] = (uint8_t)(0x10 + i);
        for (i = 0; i < sizeof(iv); i++)
            iv[i] = (uint8_t)(0xf0 - i);
        for (i = 0; i < sizeof(data); i++)
            data[i] = (uint8_t)(i * 13 + 7);

        tu_hex_encode(key, cases[c].key_len, key_hex);
        tu_hex_encode(iv, cases[c].iv_len, iv_hex);

        snprintf(in_path, sizeof(in_path), "%s", tu_tmp_path("interop_in.bin"));
        snprintf(ours_path, sizeof(ours_path), "%s",
                 tu_tmp_path("interop_ours.bin"));
        snprintf(ossl_path, sizeof(ossl_path), "%s",
                 tu_tmp_path("interop_ossl.bin"));
        snprintf(dec_path, sizeof(dec_path), "%s",
                 tu_tmp_path("interop_dec.bin"));

        CHECK(tu_write_file(in_path, data, cases[c].data_len) == 0);

        crypto_cipher_params_init(&params);
        params.mode = cases[c].mode;
        params.padding = PaddingNone;
        if (cases[c].iv_len > 0) {
            params.iv = iv;
            params.iv_len = cases[c].iv_len;
        }

        CHECK_OK(crypto_cipher_encrypt(cases[c].algo, &params, key,
                                       cases[c].key_len, data,
                                       cases[c].data_len, ours, sizeof(ours),
                                       &ours_len, NULL, 0, NULL));
        CHECK(tu_write_file(ours_path, ours, ours_len) == 0);

        if (cases[c].iv_len > 0) {
            snprintf(cmd, sizeof(cmd),
                     "openssl enc -%s -K %s -iv %s -nopad -in \"%s\" -out \"%s\"",
                     cases[c].cipher, key_hex, iv_hex, in_path, ossl_path);
        } else {
            snprintf(cmd, sizeof(cmd),
                     "openssl enc -%s -K %s -nopad -in \"%s\" -out \"%s\"",
                     cases[c].cipher, key_hex, in_path, ossl_path);
        }
        CHECK_MSG(tu_run(cmd), "openssl 加密命令执行失败");
        CHECK_MSG(tu_files_equal(ours_path, ossl_path),
                  "本库密文与 openssl 密文不一致");

        if (cases[c].iv_len > 0) {
            snprintf(cmd, sizeof(cmd),
                     "openssl enc -d -%s -K %s -iv %s -nopad -in \"%s\" -out \"%s\"",
                     cases[c].cipher, key_hex, iv_hex, ours_path, dec_path);
        } else {
            snprintf(cmd, sizeof(cmd),
                     "openssl enc -d -%s -K %s -nopad -in \"%s\" -out \"%s\"",
                     cases[c].cipher, key_hex, ours_path, dec_path);
        }
        CHECK_MSG(tu_run(cmd), "openssl 解密命令执行失败");
        CHECK_MSG(tu_files_equal(in_path, dec_path),
                  "openssl 无法正确解密本库密文");
    }
}
