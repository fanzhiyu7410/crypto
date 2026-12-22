#include "test_framework.h"
#include "test_util.h"

#include "curve25519/x25519_fe64.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MSG "cryptolib Ed25519/X25519 test message"

TEST(ed25519, key_generate_sign_verify)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    size_t sig_len = 0;

    CHECK_OK(crypto_key_generate(AsymmetricEd25519, 0, &key));
    CHECK_SIZE(crypto_key_bits(key), 255);
    CHECK(crypto_key_algorithm(key) == AsymmetricEd25519);

    crypto_signature_params_init(&params);
    params.scheme = SignatureEd25519;
    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_SIZE(sig_len, 64);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    sig[0] ^= 1;
    CHECK_ERR(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len),
              CryptoErrAuth);
    crypto_key_free(key);
}

TEST(ed25519, rfc8032_vector1)
{
    /* RFC 8032 §7.1 test 1: empty message */
    static const char *seed_hex =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    static const char *pub_hex =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    static const char *sig_hex =
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
        "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    CryptoEccKeyBlob blob;
    CryptoKey *key = NULL;
    SignatureParams params;
    uint8_t expect_sig[64];
    uint8_t sig[64];
    size_t n = 0;
    size_t sig_len = 0;

    memset(&blob, 0, sizeof(blob));
    blob.algorithm = AsymmetricEd25519;
    CHECK(tu_hex_decode(seed_hex, blob.d, sizeof(blob.d), &blob.d_len) == 0);
    CHECK(tu_hex_decode(pub_hex, blob.qx, sizeof(blob.qx), &blob.qx_len) == 0);
    blob.has_private = 1;
    CHECK_OK(crypto_key_import_ecc(&blob, &key));

    crypto_signature_params_init(&params);
    params.scheme = SignatureEd25519;
    CHECK_OK(crypto_sign(key, &params, NULL, 0, sig, sizeof(sig), &sig_len));
    CHECK(tu_hex_decode(sig_hex, expect_sig, sizeof(expect_sig), &n) == 0);
    CHECK_SIZE(n, 64);
    CHECK(memcmp(sig, expect_sig, 64) == 0);
    CHECK_OK(crypto_verify(key, &params, NULL, 0, expect_sig, 64));
    crypto_key_free(key);
}

TEST(ed25519, export_import_roundtrip)
{
    CryptoKey *key = NULL;
    CryptoKey *imp = NULL;
    CryptoEccKeyBlob blob;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    size_t sig_len = 0;

    CHECK_OK(crypto_key_generate(AsymmetricEd25519, 0, &key));
    CHECK_OK(crypto_key_export_ecc(key, 1, &blob));
    CHECK(blob.d_len == 32 && blob.qx_len == 32 && blob.qy_len == 0);
    CHECK_OK(crypto_key_import_ecc(&blob, &imp));

    crypto_signature_params_init(&params);
    params.scheme = SignatureEd25519;
    CHECK_OK(crypto_sign(imp, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));
    crypto_key_free(key);
    crypto_key_free(imp);
}

TEST(x25519, agree)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    uint8_t s1[32], s2[32];
    size_t n1 = 0, n2 = 0;

    CHECK_OK(crypto_key_generate(AsymmetricX25519, 0, &a));
    CHECK_OK(crypto_key_generate(AsymmetricX25519, 0, &b));
    CHECK_OK(crypto_agree(a, b, s1, sizeof(s1), &n1));
    CHECK_OK(crypto_agree(b, a, s2, sizeof(s2), &n2));
    CHECK_SIZE(n1, 32);
    CHECK(memcmp(s1, s2, 32) == 0);
    crypto_key_free(a);
    crypto_key_free(b);
}

TEST(x25519, rfc7748_vector)
{
    /* RFC 7748 §6.1 */
    static const char *alice_sk =
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    static const char *alice_pk =
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    static const char *bob_sk =
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    static const char *bob_pk =
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    static const char *shared =
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    CryptoEccKeyBlob ab, bb;
    CryptoKey *alice = NULL;
    CryptoKey *bob = NULL;
    uint8_t out[32], expect[32];
    size_t n = 0, elen = 0;

    memset(&ab, 0, sizeof(ab));
    memset(&bb, 0, sizeof(bb));
    ab.algorithm = bb.algorithm = AsymmetricX25519;
    CHECK(tu_hex_decode(alice_sk, ab.d, sizeof(ab.d), &ab.d_len) == 0);
    CHECK(tu_hex_decode(alice_pk, ab.qx, sizeof(ab.qx), &ab.qx_len) == 0);
    CHECK(tu_hex_decode(bob_sk, bb.d, sizeof(bb.d), &bb.d_len) == 0);
    CHECK(tu_hex_decode(bob_pk, bb.qx, sizeof(bb.qx), &bb.qx_len) == 0);
    ab.has_private = bb.has_private = 1;

    CHECK_OK(crypto_key_import_ecc(&ab, &alice));
    CHECK_OK(crypto_key_import_ecc(&bb, &bob));
    CHECK_OK(crypto_agree(alice, bob, out, sizeof(out), &n));
    CHECK(tu_hex_decode(shared, expect, sizeof(expect), &elen) == 0);
    CHECK(memcmp(out, expect, 32) == 0);
    crypto_key_free(alice);
    crypto_key_free(bob);
}

static int import_openssl_c25519(const char *priv_path,
                                 AsymmetricAlgorithm alg, CryptoKey **key_out)
{
    char cmd[4096];
    char text_path[512];
    uint8_t *text = NULL;
    size_t text_len = 0;
    CryptoEccKeyBlob blob;
    const char *p;
    char hex[256];
    size_t hlen;
    uint8_t pub[64];
    size_t pub_len = 0;

    snprintf(text_path, sizeof(text_path), "%s", tu_tmp_path("c25519.txt"));
    snprintf(cmd, sizeof(cmd),
#if defined(_WIN32)
             "cmd /c \"openssl pkey -in \"%s\" -text -noout > \"%s\"\"",
#else
             "openssl pkey -in \"%s\" -text -noout > \"%s\"",
#endif
             priv_path, text_path);
    if (!tu_run(cmd))
        return -1;
    if (tu_read_file(text_path, &text, &text_len) != 0)
        return -1;
    text = realloc(text, text_len + 1);
    if (text == NULL)
        return -1;
    text[text_len] = '\0';

    memset(&blob, 0, sizeof(blob));
    blob.algorithm = alg;
    blob.has_private = 1;

    p = strstr((char *)text, "priv:");
    if (p == NULL) {
        free(text);
        return -1;
    }
    p = strchr(p, ':');
    hlen = 0;
    if (p == NULL) {
        free(text);
        return -1;
    }
    p++;
    while (*p && hlen + 1 < sizeof(hex)) {
        if ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
            (*p >= 'A' && *p <= 'F'))
            hex[hlen++] = *p;
        else if (*p == '\n' && p[1] && p[1] != ' ' && p[1] != '\t')
            break;
        p++;
    }
    hex[hlen] = '\0';
    if (tu_hex_decode(hex, blob.d, sizeof(blob.d), &blob.d_len) != 0) {
        free(text);
        return -1;
    }

    p = strstr((char *)text, "pub:");
    if (p == NULL) {
        free(text);
        return -1;
    }
    p = strchr(p, ':');
    hlen = 0;
    if (p == NULL) {
        free(text);
        return -1;
    }
    p++;
    while (*p && hlen + 1 < sizeof(hex)) {
        if ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
            (*p >= 'A' && *p <= 'F'))
            hex[hlen++] = *p;
        else if (*p == '\n' && p[1] && p[1] != ' ' && p[1] != '\t')
            break;
        p++;
    }
    hex[hlen] = '\0';
    free(text);
    if (tu_hex_decode(hex, pub, sizeof(pub), &pub_len) != 0 || pub_len != 32)
        return -1;
    memcpy(blob.qx, pub, 32);
    blob.qx_len = 32;
    return crypto_key_import_ecc(&blob, key_out) == CryptoOK ? 0 : -1;
}

TEST(ed25519, openssl_interop)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    uint8_t *ossl_sig = NULL;
    size_t ossl_len = 0;
    size_t sig_len = 0;
    char priv[512], pub[512], msgp[512], sigp[512], cmd[4096];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    snprintf(priv, sizeof(priv), "%s", tu_tmp_path("ed_ossl.pem"));
    snprintf(pub, sizeof(pub), "%s", tu_tmp_path("ed_ossl_pub.pem"));
    snprintf(msgp, sizeof(msgp), "%s", tu_tmp_path("ed_msg.bin"));
    snprintf(sigp, sizeof(sigp), "%s", tu_tmp_path("ed_sig.bin"));

    snprintf(cmd, sizeof(cmd),
             "openssl genpkey -algorithm ED25519 -out \"%s\"", priv);
    if (!tu_run(cmd))
        TEST_SKIP("openssl 无 ED25519");
    snprintf(cmd, sizeof(cmd),
             "openssl pkey -in \"%s\" -pubout -out \"%s\"", priv, pub);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(import_openssl_c25519(priv, AsymmetricEd25519, &key) == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignatureEd25519;
    CHECK(tu_write_file(msgp, msg, sizeof(msg) - 1) == 0);

    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -sign -inkey \"%s\" -rawin -in \"%s\" -out \"%s\"",
             priv, msgp, sigp);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_read_file(sigp, &ossl_sig, &ossl_len) == 0);
    CHECK_SIZE(ossl_len, 64);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, ossl_sig,
                           ossl_len));
    free(ossl_sig);

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK(tu_write_file(sigp, sig, sig_len) == 0);
    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -verify -pubin -inkey \"%s\" -rawin "
             "-in \"%s\" -sigfile \"%s\"",
             pub, msgp, sigp);
    CHECK_MSG(tu_run(cmd), cmd);
    crypto_key_free(key);
}

TEST(x25519, openssl_agree)
{
    CryptoKey *ours = NULL;
    CryptoKey *peer = NULL;
    uint8_t s1[32], s2[32];
    size_t n1 = 0, n2 = 0;
    char apath[512], bpath[512], cmd[4096];
    uint8_t *ossl = NULL;
    size_t ossl_len = 0;

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    snprintf(apath, sizeof(apath), "%s", tu_tmp_path("x_a.pem"));
    snprintf(bpath, sizeof(bpath), "%s", tu_tmp_path("x_b.pem"));
    snprintf(cmd, sizeof(cmd),
             "openssl genpkey -algorithm X25519 -out \"%s\"", apath);
    if (!tu_run(cmd))
        TEST_SKIP("openssl 无 X25519");
    snprintf(cmd, sizeof(cmd),
             "openssl genpkey -algorithm X25519 -out \"%s\"", bpath);
    CHECK_MSG(tu_run(cmd), cmd);

    CHECK(import_openssl_c25519(apath, AsymmetricX25519, &ours) == 0);
    CHECK(import_openssl_c25519(bpath, AsymmetricX25519, &peer) == 0);
    CHECK_OK(crypto_agree(ours, peer, s1, sizeof(s1), &n1));

    {
        char outp[512];
        char bpub[512];

        snprintf(outp, sizeof(outp), "%s", tu_tmp_path("x_shared.bin"));
        snprintf(bpub, sizeof(bpub), "%s", tu_tmp_path("x_b_pub.pem"));
        snprintf(cmd, sizeof(cmd),
                 "openssl pkey -in \"%s\" -pubout -out \"%s\"", bpath, bpub);
        CHECK_MSG(tu_run(cmd), cmd);
        snprintf(cmd, sizeof(cmd),
                 "openssl pkeyutl -derive -inkey \"%s\" -peerkey \"%s\" "
                 "-out \"%s\"",
                 apath, bpub, outp);
        CHECK_MSG(tu_run(cmd), cmd);
        CHECK(tu_read_file(outp, &ossl, &ossl_len) == 0);
        CHECK_SIZE(ossl_len, 32);
        CHECK(memcmp(s1, ossl, 32) == 0);
        free(ossl);
    }
    CHECK_OK(crypto_agree(peer, ours, s2, sizeof(s2), &n2));
    CHECK(memcmp(s1, s2, 32) == 0);
    crypto_key_free(ours);
    crypto_key_free(peer);
}

/* fe64（x86 asm 或可移植 C）与 fe51 参考实现逐例对照 */
static void fe64_vs_fe51(const uint8_t n[32], const uint8_t p[32])
{
    uint8_t out64[32], out51[32];

    x25519_scalarmult_fe64(out64, n, p);
    x25519_scalarmult_fe51(out51, n, p);
    CHECK(memcmp(out64, out51, 32) == 0);
}

TEST(x25519, fe64_fe51_diff)
{
    static const char *alice_sk =
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    static const char *alice_pk =
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    static const char *bob_sk =
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
    static const char *bob_pk =
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    uint8_t ask[32], apk[32], bsk[32], bpk[32], base[32];
    uint8_t n[32], p[32];
    size_t dec = 0;
    int i;

    if (!x25519_fe64_available())
        TEST_SKIP("fe64 后端未启用");

    CHECK(tu_hex_decode(alice_sk, ask, sizeof(ask), &dec) == 0);
    CHECK(tu_hex_decode(alice_pk, apk, sizeof(apk), &dec) == 0);
    CHECK(tu_hex_decode(bob_sk, bsk, sizeof(bsk), &dec) == 0);
    CHECK(tu_hex_decode(bob_pk, bpk, sizeof(bpk), &dec) == 0);
    memset(base, 0, sizeof(base));
    base[0] = 9;

    /* RFC 7748 §6.1：双方私钥 × 对方公钥 / 基点 */
    fe64_vs_fe51(ask, bpk);
    fe64_vs_fe51(bsk, apk);
    fe64_vs_fe51(ask, base);
    fe64_vs_fe51(bsk, base);

    /* 边界输入：全 0、全 0xff（含 bit255 置位的点） */
    memset(n, 0, sizeof(n));
    memset(p, 0, sizeof(p));
    fe64_vs_fe51(n, p);
    memset(n, 0xff, sizeof(n));
    memset(p, 0xff, sizeof(p));
    fe64_vs_fe51(n, p);

    /* 随机差分 */
    for (i = 0; i < 64; i++) {
        CHECK_OK(crypto_random(n, sizeof(n)));
        CHECK_OK(crypto_random(p, sizeof(p)));
        fe64_vs_fe51(n, p);
    }
}
