#include "test_framework.h"
#include "test_rsa_bridge.h"
#include "test_util.h"

#include "common/cpu.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SIG_BUF 512
#define MSG "cryptolib RSA interoperability test message"

static CryptoKey *g_key;

static CryptoKey *rsa_key(void)
{
    if (g_key == NULL) {
        if (crypto_key_generate(AsymmetricRSA1024, 0, &g_key) != CryptoOK)
            return NULL;
    }
    return g_key;
}

static void tpath(char *dst, size_t cap, const char *name)
{
    snprintf(dst, cap, "%s", tu_tmp_path(name));
}

static int write_keys(void)
{
    CryptoKey *key = rsa_key();
    char priv_path[1024];
    char pub_path[1024];

    if (key == NULL)
        return -1;
    tpath(priv_path, sizeof(priv_path), "rsa_priv.pem");
    tpath(pub_path, sizeof(pub_path), "rsa_pub.pem");
    return tu_rsa_write_openssl_pem(key, priv_path, pub_path);
}

static int write_bytes(const char *name, const void *data, size_t len)
{
    char path[1024];
    tpath(path, sizeof(path), name);
    return tu_write_file(path, data, len);
}

static int read_bytes(const char *name, uint8_t *buf, size_t cap, size_t *len)
{
    char path[1024];
    uint8_t *p = NULL;
    size_t n = 0;

    tpath(path, sizeof(path), name);
    if (tu_read_file(path, &p, &n) != 0)
        return -1;
    if (n > cap) {
        free(p);
        return -1;
    }
    memcpy(buf, p, n);
    *len = n;
    free(p);
    return 0;
}

TEST(rsa, key_generate)
{
    CryptoKey *key = rsa_key();

    CHECK(key != NULL);
    CHECK_SIZE(crypto_key_bits(key), 1024);
    CHECK(crypto_key_algorithm(key) == AsymmetricRSA1024);
}

TEST(rsa, pkcs1v15_sign_verify)
{
    CryptoKey *key = rsa_key();
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;

    CHECK(key != NULL);
    crypto_signature_params_init(&params);
    params.scheme = SignaturePKCS1v15;
    params.digest = DigestSHA256;

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_SIZE(sig_len, 128);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    sig[0] ^= 0x01;
    CHECK_ERR(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len),
              CryptoErrAuth);
}

TEST(rsa, pss_sign_verify)
{
    CryptoKey *key = rsa_key();
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;

    CHECK(key != NULL);
    crypto_signature_params_init(&params);
    params.scheme = SignaturePSS;
    params.digest = DigestSHA256;
    params.salt_len = 32;

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));
}

TEST(rsa, openssl_verify_our_signature)
{
    CryptoKey *key = rsa_key();
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;
    char cmd[4096];
    char msg_path[1024], sig_path[1024], pub_path[1024];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");
    CHECK(key != NULL);
    CHECK(write_keys() == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignaturePKCS1v15;
    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));

    tpath(msg_path, sizeof(msg_path), "rsa_msg.bin");
    tpath(sig_path, sizeof(sig_path), "rsa_sig.bin");
    tpath(pub_path, sizeof(pub_path), "rsa_pub.pem");
    CHECK(write_bytes("rsa_msg.bin", msg, sizeof(msg) - 1) == 0);
    CHECK(write_bytes("rsa_sig.bin", sig, sig_len) == 0);

    snprintf(cmd, sizeof(cmd),
             "openssl dgst -sha256 -verify \"%s\" -signature \"%s\" \"%s\"",
             pub_path, sig_path, msg_path);
    CHECK_MSG(tu_run(cmd), cmd);
}

TEST(rsa, verify_openssl_signature)
{
    CryptoKey *key = rsa_key();
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;
    char cmd[4096];
    char msg_path[1024], sig_path[1024], priv_path[1024];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");
    CHECK(key != NULL);
    CHECK(write_keys() == 0);

    tpath(msg_path, sizeof(msg_path), "rsa_msg.bin");
    tpath(sig_path, sizeof(sig_path), "rsa_ossl_sig.bin");
    tpath(priv_path, sizeof(priv_path), "rsa_priv.pem");
    CHECK(write_bytes("rsa_msg.bin", msg, sizeof(msg) - 1) == 0);

    snprintf(cmd, sizeof(cmd),
             "openssl dgst -sha256 -sign \"%s\" -out \"%s\" \"%s\"",
             priv_path, sig_path, msg_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(read_bytes("rsa_ossl_sig.bin", sig, sizeof(sig), &sig_len) == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignaturePKCS1v15;
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    snprintf(cmd, sizeof(cmd),
             "openssl dgst -sha256 -sign \"%s\" -out \"%s\" "
             "-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 "
             "-sigopt rsa_mgf1_md:sha256 \"%s\"",
             priv_path, sig_path, msg_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(read_bytes("rsa_ossl_sig.bin", sig, sizeof(sig), &sig_len) == 0);

    params.scheme = SignaturePSS;
    params.salt_len = 32;
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));
}

TEST(rsa, openssl_verify_our_pss)
{
    CryptoKey *key = rsa_key();
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;
    char cmd[4096];
    char msg_path[1024], sig_path[1024], pub_path[1024];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");
    CHECK(key != NULL);
    CHECK(write_keys() == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignaturePSS;
    params.salt_len = 32;
    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));

    tpath(msg_path, sizeof(msg_path), "rsa_msg.bin");
    tpath(sig_path, sizeof(sig_path), "rsa_pss_sig.bin");
    tpath(pub_path, sizeof(pub_path), "rsa_pub.pem");
    CHECK(write_bytes("rsa_msg.bin", msg, sizeof(msg) - 1) == 0);
    CHECK(write_bytes("rsa_pss_sig.bin", sig, sig_len) == 0);

    snprintf(cmd, sizeof(cmd),
             "openssl dgst -sha256 -verify \"%s\" -signature \"%s\" "
             "-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 "
             "-sigopt rsa_mgf1_md:sha256 \"%s\"",
             pub_path, sig_path, msg_path);
    CHECK_MSG(tu_run(cmd), cmd);
}

TEST(rsa, pkcs1v15_encrypt_decrypt)
{
    CryptoKey *key = rsa_key();
    AsymmetricEncryptParams params;
    const uint8_t msg[] = MSG;
    uint8_t ct[SIG_BUF];
    uint8_t pt[SIG_BUF];
    size_t ct_len = 0, pt_len = 0;

    CHECK(key != NULL);
    crypto_asymmetric_encrypt_params_init(&params);
    params.padding = AsymmetricPaddingPKCS1v15;

    CHECK_OK(crypto_public_encrypt(key, &params, msg, sizeof(msg) - 1,
                                   ct, sizeof(ct), &ct_len));
    CHECK_SIZE(ct_len, 128);
    CHECK_OK(crypto_private_decrypt(key, &params, ct, ct_len,
                                    pt, sizeof(pt), &pt_len));
    CHECK_SIZE(pt_len, sizeof(msg) - 1);
    CHECK(memcmp(pt, msg, pt_len) == 0);
}

TEST(rsa, oaep_encrypt_decrypt)
{
    CryptoKey *key = rsa_key();
    AsymmetricEncryptParams params;
    const uint8_t msg[] = MSG;
    uint8_t ct[SIG_BUF];
    uint8_t pt[SIG_BUF];
    size_t ct_len = 0, pt_len = 0;

    CHECK(key != NULL);
    crypto_asymmetric_encrypt_params_init(&params);
    params.padding = AsymmetricPaddingOAEP;
    params.oaep_digest = DigestSHA256;

    CHECK_OK(crypto_public_encrypt(key, &params, msg, sizeof(msg) - 1,
                                   ct, sizeof(ct), &ct_len));
    CHECK_OK(crypto_private_decrypt(key, &params, ct, ct_len,
                                    pt, sizeof(pt), &pt_len));
    CHECK_SIZE(pt_len, sizeof(msg) - 1);
    CHECK(memcmp(pt, msg, pt_len) == 0);
}

TEST(rsa, openssl_encrypt_decrypt)
{
    CryptoKey *key = rsa_key();
    AsymmetricEncryptParams params;
    const uint8_t msg[] = MSG;
    uint8_t ct[SIG_BUF];
    uint8_t pt[SIG_BUF];
    size_t ct_len = 0, pt_len = 0;
    char cmd[4096];
    char msg_path[1024], ct_path[1024], pt_path[1024];
    char priv_path[1024], pub_path[1024];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");
    CHECK(key != NULL);
    CHECK(write_keys() == 0);

    tpath(msg_path, sizeof(msg_path), "rsa_msg.bin");
    tpath(ct_path, sizeof(ct_path), "rsa_ct.bin");
    tpath(pt_path, sizeof(pt_path), "rsa_pt.bin");
    tpath(priv_path, sizeof(priv_path), "rsa_priv.pem");
    tpath(pub_path, sizeof(pub_path), "rsa_pub.pem");
    CHECK(write_bytes("rsa_msg.bin", msg, sizeof(msg) - 1) == 0);

    crypto_asymmetric_encrypt_params_init(&params);
    params.padding = AsymmetricPaddingPKCS1v15;
    CHECK_OK(crypto_public_encrypt(key, &params, msg, sizeof(msg) - 1,
                                   ct, sizeof(ct), &ct_len));
    CHECK(write_bytes("rsa_ct.bin", ct, ct_len) == 0);
    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -decrypt -inkey \"%s\" -in \"%s\" -out \"%s\"",
             priv_path, ct_path, pt_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_files_equal(msg_path, pt_path));

    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -encrypt -pubin -inkey \"%s\" -in \"%s\" -out \"%s\"",
             pub_path, msg_path, ct_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(read_bytes("rsa_ct.bin", ct, sizeof(ct), &ct_len) == 0);
    CHECK_OK(crypto_private_decrypt(key, &params, ct, ct_len,
                                    pt, sizeof(pt), &pt_len));
    CHECK_SIZE(pt_len, sizeof(msg) - 1);
    CHECK(memcmp(pt, msg, pt_len) == 0);

    params.padding = AsymmetricPaddingOAEP;
    params.oaep_digest = DigestSHA256;
    CHECK_OK(crypto_public_encrypt(key, &params, msg, sizeof(msg) - 1,
                                   ct, sizeof(ct), &ct_len));
    CHECK(write_bytes("rsa_ct.bin", ct, ct_len) == 0);
    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -decrypt -inkey \"%s\" -in \"%s\" -out \"%s\" "
             "-pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 "
             "-pkeyopt rsa_mgf1_md:sha256",
             priv_path, ct_path, pt_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_files_equal(msg_path, pt_path));

    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -encrypt -pubin -inkey \"%s\" -in \"%s\" "
             "-out \"%s\" -pkeyopt rsa_padding_mode:oaep "
             "-pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256",
             pub_path, msg_path, ct_path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(read_bytes("rsa_ct.bin", ct, sizeof(ct), &ct_len) == 0);
    CHECK_OK(crypto_private_decrypt(key, &params, ct, ct_len,
                                    pt, sizeof(pt), &pt_len));
    CHECK_SIZE(pt_len, sizeof(msg) - 1);
    CHECK(memcmp(pt, msg, pt_len) == 0);
}

TEST(rsa, key_export_import)
{
    CryptoKey *key = rsa_key();
    CryptoKey *loaded = NULL;
    CryptoRsaKeyBlob blob;
    const uint8_t msg[] = MSG;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;
    SignatureParams params;

    CHECK(key != NULL);
    crypto_signature_params_init(&params);

    CHECK_OK(crypto_key_export_rsa(key, 1, &blob));
    CHECK(blob.has_private);
    CHECK(blob.n_len > 0 && blob.d_len > 0);
    CHECK_OK(crypto_key_import_rsa(&blob, &loaded));
    CHECK_SIZE(crypto_key_bits(loaded), 1024);
    CHECK_OK(crypto_sign(loaded, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    crypto_key_free(loaded);
    loaded = NULL;

    CHECK_OK(crypto_key_export_rsa(key, 0, &blob));
    CHECK(!blob.has_private);
    CHECK(blob.d_len == 0);
    CHECK_OK(crypto_key_import_rsa(&blob, &loaded));
    CHECK_OK(crypto_verify(loaded, &params, msg, sizeof(msg) - 1, sig, sig_len));
    crypto_key_free(loaded);
}

TEST(rsa, openssl_key_check)
{
    CryptoKey *key = rsa_key();
    char cmd[4096];
    char priv_path[1024];
    char pub_path[1024];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");
    CHECK(key != NULL);
    CHECK(write_keys() == 0);

    tpath(priv_path, sizeof(priv_path), "rsa_priv.pem");
    tpath(pub_path, sizeof(pub_path), "rsa_pub.pem");

    snprintf(cmd, sizeof(cmd),
             "openssl pkey -in \"%s\" -check -noout", priv_path);
    CHECK_MSG(tu_run(cmd), cmd);
    snprintf(cmd, sizeof(cmd),
             "openssl pkey -pubin -in \"%s\" -noout", pub_path);
    CHECK_MSG(tu_run(cmd), cmd);
}

TEST(rsa, import_openssl_key)
{
    CryptoKey *key = NULL;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;
    char path[1024];
    char cmd[4096];
    SignatureParams params;
    const uint8_t msg[] = MSG;

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    tpath(path, sizeof(path), "ossl_rsa.pem");
    snprintf(cmd, sizeof(cmd), "openssl genrsa -out \"%s\" 1024", path);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_rsa_import_openssl_pem(path, &key) == 0);
    CHECK_SIZE(crypto_key_bits(key), 1024);

    crypto_signature_params_init(&params);
    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    crypto_key_free(key);
}

TEST(rsa, errors)
{
    CryptoKey *key = rsa_key();
    const uint8_t msg[] = MSG;
    uint8_t sig[SIG_BUF];
    size_t sig_len = 0;
    uint8_t ct[SIG_BUF];
    size_t ct_len = 0;
    uint8_t garbage[SIG_BUF];
    size_t i;

    CHECK(key != NULL);

    CHECK_ERR(crypto_sign(key, NULL, msg, sizeof(msg) - 1,
                          sig, 8, &sig_len),
              CryptoErrSize);
    CHECK_SIZE(sig_len, 128);

    CHECK_ERR(crypto_verify(key, NULL, msg, sizeof(msg) - 1,
                            sig, 127),
              CryptoErrAuth);

    CHECK_OK(crypto_public_encrypt(key, NULL, msg, sizeof(msg) - 1,
                                   ct, sizeof(ct), &ct_len));
    for (i = 0; i < sizeof(garbage); i++)
        garbage[i] = (uint8_t)(i * 7 + 1);
    CHECK_ERR(crypto_private_decrypt(key, NULL, garbage, 128,
                                     ct, sizeof(ct), &ct_len),
              CryptoErrPadding);

    CHECK_ERR(crypto_key_generate(AsymmetricECC256, 0, NULL),
              CryptoErrParam);
    {
        CryptoKey *tmp = NULL;
        /* SM2 已实现，非法超大 RSA 位数仍应失败 */
        CHECK_ERR(crypto_key_generate(AsymmetricRSA1024, 511, &tmp),
                  CryptoErrParam);
        CHECK(tmp == NULL);
    }
}

/* 多档 IFMA：1024/2048/3072/4096 签名验签；强制关 IFMA 后再验一次 */
TEST(rsa, multi_size_pkcs1_ifma)
{
    static const AsymmetricAlgorithm algos[] = {
        AsymmetricRSA1024,
        AsymmetricRSA2048,
        AsymmetricRSA3072,
        AsymmetricRSA4096,
    };
    static const size_t expect_sig[] = {128, 256, 384, 512};
    const uint8_t msg[] = MSG;
    size_t i;

    for (i = 0; i < sizeof(algos) / sizeof(algos[0]); i++) {
        CryptoKey *key = NULL;
        SignatureParams params;
        uint8_t sig[SIG_BUF];
        size_t sig_len = 0;

        CHECK_OK(crypto_key_generate(algos[i], 0, &key));
        crypto_signature_params_init(&params);
        params.scheme = SignaturePKCS1v15;
        params.digest = DigestSHA256;

        cl_cpu_features_override(0, 0);
        CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1, sig,
                             sizeof(sig), &sig_len));
        CHECK_SIZE(sig_len, expect_sig[i]);
        CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig,
                               sig_len));

        /* 关 IFMA（清 AVX512IFMA）后再验，确保与软路径一致 */
        cl_cpu_features_override(1, CL_CPU_AESNI | CL_CPU_ADX | CL_CPU_BMI2);
        CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig,
                               sig_len));
        cl_cpu_features_override(0, 0);

        crypto_key_free(key);
    }
}

/* 导入 p < q 的密钥（由库自行补 CRT 参数）：软/硬路径签名都须与原密钥一致 */
TEST(rsa, import_p_less_than_q)
{
    static CryptoRsaKeyBlob blob;
    uint8_t tmp[CRYPTO_RSA_MAX_BYTES];
    uint8_t s1[SIG_BUF], s2[SIG_BUF];
    size_t n1 = 0, n2 = 0, tl;
    int i, round;

    /* 是否触发取决于 q-p 的大小与消息，故用多把密钥 */
    for (round = 0; round < 8; round++) {
        CryptoKey *key = NULL, *swapped = NULL;

        CHECK_OK(crypto_key_generate(AsymmetricRSA1024, 0, &key));
        CHECK_OK(crypto_key_export_rsa(key, 1, &blob));
        memcpy(tmp, blob.p, sizeof(tmp));
        memcpy(blob.p, blob.q, sizeof(tmp));
        memcpy(blob.q, tmp, sizeof(tmp));
        tl = blob.p_len;
        blob.p_len = blob.q_len;
        blob.q_len = tl;
        blob.dp_len = blob.dq_len = blob.qinv_len = 0;
        CHECK_OK(crypto_key_import_rsa(&blob, &swapped));

        cl_cpu_features_override(round & 1, 0);
        for (i = 0; i < 60; i++) {
            CHECK_OK(crypto_sign(key, NULL, &i, sizeof(i), s1, sizeof(s1), &n1));
            CHECK_OK(crypto_sign(swapped, NULL, &i, sizeof(i), s2, sizeof(s2), &n2));
            CHECK_SIZE(n1, n2);
            CHECK_BUF(s1, s2, n1);
        }
        cl_cpu_features_override(0, 0);
        crypto_key_free(key);
        crypto_key_free(swapped);
    }
    memset(&blob, 0, sizeof(blob));
}

/* 坏密钥：结构错误在导入时拒绝；dp 不一致时拒绝输出签名（否则泄露素因子） */
TEST(rsa, import_rejects_inconsistent)
{
    static CryptoRsaKeyBlob good, bad;
    CryptoKey *k = NULL;
    uint8_t sig[SIG_BUF];
    size_t n = 0;

    CHECK(rsa_key() != NULL);
    CHECK_OK(crypto_key_export_rsa(rsa_key(), 1, &good));

    bad = good;
    bad.e[bad.e_len - 1] ^= 1; /* 偶数 e */
    CHECK_ERR(crypto_key_import_rsa(&bad, &k), CryptoErrKey);
    bad = good;
    bad.p[bad.p_len - 1] ^= 2; /* p·q ≠ n */
    CHECK_ERR(crypto_key_import_rsa(&bad, &k), CryptoErrKey);

    bad = good;
    bad.dp[bad.dp_len - 1] ^= 2;
    CHECK_OK(crypto_key_import_rsa(&bad, &k));
    CHECK(crypto_sign(k, NULL, MSG, strlen(MSG), sig, sizeof(sig), &n) != CryptoOK);
    crypto_key_free(k);
    memset(&good, 0, sizeof(good));
    memset(&bad, 0, sizeof(bad));
}

/* 两种填充 × 全部明文长度往返；任意篡改都必须失败 */
TEST(rsa, decrypt_padding_sweep)
{
    AsymmetricEncryptParams p;
    uint8_t msg[128], ct[SIG_BUF], out[SIG_BUF];
    size_t cl = 0, ol = 0, len, max;
    int oaep;

    CHECK(rsa_key() != NULL);
    memset(msg, 0, sizeof(msg)); /* 全 0 明文：分隔符判定的边界情形 */
    for (oaep = 0; oaep < 2; oaep++) {
        crypto_asymmetric_encrypt_params_init(&p);
        p.padding = oaep ? AsymmetricPaddingOAEP : AsymmetricPaddingPKCS1v15;
        max = oaep ? 128 - 2 * 32 - 2 : 128 - 11;
        for (len = 0; len <= max; len++) {
            CHECK_OK(crypto_public_encrypt(rsa_key(), &p, msg, len, ct, sizeof(ct), &cl));
            CHECK_OK(crypto_private_decrypt(rsa_key(), &p, ct, cl, out, sizeof(out), &ol));
            CHECK_SIZE(ol, len);
            CHECK_BUF(msg, out, len);
            if (oaep) {
                ct[cl - 1] ^= 1;
                CHECK_ERR(crypto_private_decrypt(rsa_key(), &p, ct, cl, out,
                                                 sizeof(out), &ol),
                          CryptoErrPadding);
            }
        }
    }
}
