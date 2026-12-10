#include "test_framework.h"
#include "test_ecc_bridge.h"
#include "test_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MSG "cryptolib ECC interoperability test message"

static void tpath(char *dst, size_t cap, const char *name)
{
    snprintf(dst, cap, "%s", tu_tmp_path(name));
}

TEST(ecc, key_generate_p256)
{
    CryptoKey *key = NULL;

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &key));
    CHECK(key != NULL);
    CHECK_SIZE(crypto_key_bits(key), 256);
    CHECK(crypto_key_algorithm(key) == AsymmetricECC256);
    crypto_key_free(key);
}

TEST(ecc, ecdsa_sign_verify_p256)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[160];
    size_t sig_len = 0;

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &key));
    crypto_signature_params_init(&params);
    params.scheme = SignatureECDSA;
    params.digest = DigestSHA256;

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_SIZE(sig_len, 64);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    sig[0] ^= 0x01;
    CHECK_ERR(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len),
              CryptoErrAuth);
    crypto_key_free(key);
}

TEST(ecc, ecdsa_sign_verify_p384_p521)
{
    AsymmetricAlgorithm algs[] = {
        AsymmetricECC384, AsymmetricECC512
    };
    size_t expect[] = { 96, 132 };
    size_t i;

    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        CryptoKey *key = NULL;
        SignatureParams params;
        const uint8_t msg[] = MSG;
        uint8_t sig[160];
        size_t sig_len = 0;
        DigestAlgorithm dig =
            (algs[i] == AsymmetricECC384) ? DigestSHA384 : DigestSHA512;

        CHECK_OK(crypto_key_generate(algs[i], 0, &key));
        crypto_signature_params_init(&params);
        params.scheme = SignatureECDSA;
        params.digest = dig;
        CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                             sig, sizeof(sig), &sig_len));
        CHECK_SIZE(sig_len, expect[i]);
        CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1,
                               sig, sig_len));
        crypto_key_free(key);
    }
}

TEST(ecc, ecdh_agree)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    uint8_t s1[66], s2[66];
    size_t n1 = 0, n2 = 0;

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &a));
    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &b));
    CHECK_OK(crypto_agree(a, b, s1, sizeof(s1), &n1));
    CHECK_OK(crypto_agree(b, a, s2, sizeof(s2), &n2));
    CHECK_SIZE(n1, 32);
    CHECK_SIZE(n2, 32);
    CHECK(memcmp(s1, s2, n1) == 0);
    crypto_key_free(a);
    crypto_key_free(b);
}

TEST(ecc, key_export_import)
{
    CryptoKey *key = NULL;
    CryptoKey *loaded = NULL;
    CryptoEccKeyBlob blob;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    size_t sig_len = 0;

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &key));
    CHECK_OK(crypto_key_export_ecc(key, 1, &blob));
    CHECK(blob.has_private);
    CHECK_OK(crypto_key_import_ecc(&blob, &loaded));

    crypto_signature_params_init(&params);
    params.scheme = SignatureECDSA;
    CHECK_OK(crypto_sign(loaded, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    crypto_key_free(loaded);
    loaded = NULL;
    CHECK_OK(crypto_key_export_ecc(key, 0, &blob));
    CHECK(!blob.has_private);
    CHECK_OK(crypto_key_import_ecc(&blob, &loaded));
    CHECK_OK(crypto_verify(loaded, &params, msg, sizeof(msg) - 1, sig, sig_len));

    crypto_key_free(loaded);
    crypto_key_free(key);
}

TEST(ecc, openssl_verify_our_signature)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    uint8_t der[160];
    size_t sig_len = 0, der_len = 0;
    char cmd[4096];
    char msg_path[1024], sig_path[1024], pub_path[1024], priv_path[1024];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &key));
    tpath(priv_path, sizeof(priv_path), "ecc_priv.pem");
    tpath(pub_path, sizeof(pub_path), "ecc_pub.pem");
    CHECK(tu_ecc_write_openssl_pem(key, priv_path, pub_path) == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignatureECDSA;
    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK(tu_ecdsa_raw_to_der(sig, sig_len, der, sizeof(der), &der_len) == 0);

    tpath(msg_path, sizeof(msg_path), "ecc_msg.bin");
    tpath(sig_path, sizeof(sig_path), "ecc_sig.der");
    CHECK(tu_write_file(msg_path, msg, sizeof(msg) - 1) == 0);
    CHECK(tu_write_file(sig_path, der, der_len) == 0);

    snprintf(cmd, sizeof(cmd),
             "openssl dgst -sha256 -verify \"%s\" -signature \"%s\" \"%s\"",
             pub_path, sig_path, msg_path);
    CHECK_MSG(tu_run(cmd), cmd);
    crypto_key_free(key);
}

TEST(ecc, verify_openssl_signature)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t *der = NULL;
    size_t der_len = 0;
    uint8_t raw[64];
    size_t raw_len = 0;
    char cmd[4096];
    char msg_path[1024], sig_path[1024], priv_path[1024], pub_path[1024];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &key));
    tpath(priv_path, sizeof(priv_path), "ecc_priv.pem");
    tpath(pub_path, sizeof(pub_path), "ecc_pub.pem");
    CHECK(tu_ecc_write_openssl_pem(key, priv_path, pub_path) == 0);

    tpath(msg_path, sizeof(msg_path), "ecc_msg.bin");
    tpath(sig_path, sizeof(sig_path), "ecc_ossl_sig.der");
    CHECK(tu_write_file(msg_path, msg, sizeof(msg) - 1) == 0);
    snprintf(cmd, sizeof(cmd),
             "openssl dgst -sha256 -sign \"%s\" -out \"%s\" \"%s\"",
             priv_path, sig_path, msg_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_read_file(sig_path, &der, &der_len) == 0);
    CHECK(tu_ecdsa_der_to_raw(der, der_len, 32, raw, sizeof(raw), &raw_len) == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignatureECDSA;
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, raw, raw_len));

    free(der);
    crypto_key_free(key);
}

TEST(ecc, import_openssl_key)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    size_t sig_len = 0;
    char path[1024];
    char cmd[4096];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    tpath(path, sizeof(path), "ossl_ec.pem");
    snprintf(cmd, sizeof(cmd),
             "openssl ecparam -name prime256v1 -genkey -noout -out \"%s\"",
             path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_ecc_import_openssl_pem(path, AsymmetricECC256, &key) == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignatureECDSA;
    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));
    crypto_key_free(key);
}

TEST(ecc, openssl_ecdh)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    uint8_t ours[32];
    size_t ours_len = 0;
    char apath[1024], bpath[1024], bpub[1024], secret_path[1024];
    char cmd[4096];
    uint8_t *ossl = NULL;
    size_t ossl_len = 0;

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &a));
    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &b));
    tpath(apath, sizeof(apath), "ecdh_a.pem");
    tpath(bpath, sizeof(bpath), "ecdh_b.pem");
    tpath(bpub, sizeof(bpub), "ecdh_b_pub.pem");
    CHECK(tu_ecc_write_openssl_pem(a, apath, tu_tmp_path("ecdh_a_pub.pem")) == 0);
    CHECK(tu_ecc_write_openssl_pem(b, bpath, bpub) == 0);

    CHECK_OK(crypto_agree(a, b, ours, sizeof(ours), &ours_len));

    tpath(secret_path, sizeof(secret_path), "ecdh_ossl.bin");
    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -derive -inkey \"%s\" -peerkey \"%s\" -out \"%s\"",
             apath, bpub, secret_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_read_file(secret_path, &ossl, &ossl_len) == 0);
    CHECK_SIZE(ossl_len, ours_len);
    CHECK(memcmp(ours, ossl, ours_len) == 0);

    free(ossl);
    crypto_key_free(a);
    crypto_key_free(b);
}
