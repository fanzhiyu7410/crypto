#include "test_framework.h"
#include "ecc/ecc.h"
#include "test_ecc_bridge.h"
#include "test_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MSG "cryptolib SM2 interoperability test message"

static void tpath(char *dst, size_t cap, const char *name)
{
    snprintf(dst, cap, "%s", tu_tmp_path(name));
}

TEST(sm2, key_generate)
{
    CryptoKey *key = NULL;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &key));
    CHECK(key != NULL);
    CHECK_SIZE(crypto_key_bits(key), 256);
    CHECK(crypto_key_algorithm(key) == AsymmetricSM2);
    crypto_key_free(key);
}

TEST(sm2, sign_verify_default_userid)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    size_t sig_len = 0;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &key));
    crypto_signature_params_init(&params);
    params.scheme = SignatureSM2;

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_SIZE(sig_len, 64);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    sig[0] ^= 0x01;
    CHECK_ERR(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len),
              CryptoErrAuth);
    crypto_key_free(key);
}

TEST(sm2, sign_verify_custom_userid)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    const uint8_t uid[] = "Alice";
    uint8_t sig[64];
    size_t sig_len = 0;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &key));
    crypto_signature_params_init(&params);
    params.scheme = SignatureSM2;
    params.user_id = uid;
    params.user_id_len = sizeof(uid) - 1;

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    /* 默认 userid 应失败 */
    crypto_signature_params_init(&params);
    params.scheme = SignatureSM2;
    CHECK_ERR(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len),
              CryptoErrAuth);
    crypto_key_free(key);
}

TEST(sm2, encrypt_decrypt_c1c3c2)
{
    CryptoKey *key = NULL;
    const uint8_t plain[] = "hello SM2 ciphertext";
    uint8_t cipher[256];
    uint8_t recovered[256];
    size_t clen = 0;
    size_t plen = 0;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &key));
    CHECK_OK(crypto_public_encrypt(key, NULL, plain, sizeof(plain) - 1,
                                   cipher, sizeof(cipher), &clen));
    CHECK(clen == 65 + 32 + (sizeof(plain) - 1));
    CHECK_OK(crypto_private_decrypt(key, NULL, cipher, clen,
                                    recovered, sizeof(recovered), &plen));
    CHECK_SIZE(plen, sizeof(plain) - 1);
    CHECK(memcmp(plain, recovered, plen) == 0);

    cipher[70] ^= 0x01;
    CHECK_ERR(crypto_private_decrypt(key, NULL, cipher, clen,
                                     recovered, sizeof(recovered), &plen),
              CryptoErrAuth);
    crypto_key_free(key);
}

TEST(sm2, decrypt_accepts_c1c2c3)
{
    CryptoKey *key = NULL;
    const uint8_t plain[] = "layout";
    uint8_t cipher[256];
    uint8_t alt[256];
    uint8_t recovered[64];
    size_t clen = 0;
    size_t plen = 0;
    size_t msg_len;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &key));
    CHECK_OK(crypto_public_encrypt(key, NULL, plain, sizeof(plain) - 1,
                                   cipher, sizeof(cipher), &clen));
    msg_len = sizeof(plain) - 1;

    /* 手工重排为 C1||C2||C3 */
    memcpy(alt, cipher, 65);
    memcpy(alt + 65, cipher + 65 + 32, msg_len);
    memcpy(alt + 65 + msg_len, cipher + 65, 32);

    CHECK_OK(crypto_private_decrypt(key, NULL, alt, clen,
                                    recovered, sizeof(recovered), &plen));
    CHECK_SIZE(plen, msg_len);
    CHECK(memcmp(plain, recovered, plen) == 0);
    crypto_key_free(key);
}

TEST(sm2, agree_ecdh_like)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    uint8_t s1[32];
    uint8_t s2[32];
    size_t n1 = 0;
    size_t n2 = 0;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &a));
    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &b));
    CHECK_OK(crypto_agree(a, b, s1, sizeof(s1), &n1));
    CHECK_OK(crypto_agree(b, a, s2, sizeof(s2), &n2));
    CHECK_SIZE(n1, 32);
    CHECK_SIZE(n2, 32);
    CHECK(memcmp(s1, s2, 32) == 0);
    crypto_key_free(a);
    crypto_key_free(b);
}

TEST(sm2, key_exchange_full)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    CryptoKey *ra = NULL;
    CryptoKey *rb = NULL;
    Sm2ExchangeParams pa, pb;
    uint8_t ka[32], kb[32];
    uint8_t sa[32], sb[32];
    static const uint8_t id_a[] = "ALICE123@YAHOO.COM";
    static const uint8_t id_b[] = "BILL456@YAHOO.COM";

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &a));
    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &b));
    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &ra));
    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &rb));

    crypto_sm2_exchange_params_init(&pa);
    pa.role = Sm2ExchangeInitiator;
    pa.self_id = id_a;
    pa.self_id_len = sizeof(id_a) - 1;
    pa.peer_id = id_b;
    pa.peer_id_len = sizeof(id_b) - 1;
    pa.key_len = 16;

    crypto_sm2_exchange_params_init(&pb);
    pb.role = Sm2ExchangeResponder;
    pb.self_id = id_b;
    pb.self_id_len = sizeof(id_b) - 1;
    pb.peer_id = id_a;
    pb.peer_id_len = sizeof(id_a) - 1;
    pb.key_len = 16;

    /* 先各自算出 K 与确认字（不验对端） */
    CHECK_OK(crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, NULL, 0));
    CHECK_OK(crypto_sm2_exchange(&pb, b, rb, a, ra, kb, sb, NULL, 0));
    CHECK(memcmp(ka, kb, 16) == 0);

    /* 带确认字互验 */
    CHECK_OK(crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, sb, 32));
    CHECK_OK(crypto_sm2_exchange(&pb, b, rb, a, ra, kb, sb, sa, 32));
    CHECK(memcmp(ka, kb, 16) == 0);

    /* 篡改确认字应失败 */
    sb[0] ^= 0x01;
    CHECK_ERR(crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, sb, 32),
              CryptoErrAuth);

    crypto_key_free(a);
    crypto_key_free(b);
    crypto_key_free(ra);
    crypto_key_free(rb);
}

TEST(sm2, key_exchange_default_ids)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    CryptoKey *ra = NULL;
    CryptoKey *rb = NULL;
    Sm2ExchangeParams pa, pb;
    uint8_t ka[32], kb[32];

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &a));
    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &b));
    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &ra));
    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &rb));

    crypto_sm2_exchange_params_init(&pa);
    pa.role = Sm2ExchangeInitiator;
    pa.key_len = 32;
    crypto_sm2_exchange_params_init(&pb);
    pb.role = Sm2ExchangeResponder;
    pb.key_len = 32;

    CHECK_OK(crypto_sm2_exchange(&pa, a, ra, b, rb, ka, NULL, NULL, 0));
    CHECK_OK(crypto_sm2_exchange(&pb, b, rb, a, ra, kb, NULL, NULL, 0));
    CHECK(memcmp(ka, kb, 32) == 0);

    crypto_key_free(a);
    crypto_key_free(b);
    crypto_key_free(ra);
    crypto_key_free(rb);
}

TEST(sm2, export_import_roundtrip)
{
    CryptoKey *key = NULL;
    CryptoKey *imp = NULL;
    CryptoEccKeyBlob blob;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    size_t sig_len = 0;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &key));
    CHECK_OK(crypto_key_export_ecc(key, 1, &blob));
    CHECK(blob.algorithm == AsymmetricSM2);
    CHECK_OK(crypto_key_import_ecc(&blob, &imp));

    crypto_signature_params_init(&params);
    params.scheme = SignatureSM2;
    CHECK_OK(crypto_sign(imp, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));
    crypto_key_free(key);
    crypto_key_free(imp);
}

/* 从 openssl pkey -text 解析 priv/pub 十六进制 */
static int parse_hex_field(const char *text, const char *label,
                           uint8_t *out, size_t cap, size_t *out_len)
{
    const char *p = strstr(text, label);
    char hex[512];
    size_t hlen = 0;

    if (p == NULL)
        return -1;
    p = strchr(p, ':');
    if (p == NULL)
        return -1;
    p++;
    while (*p && hlen + 1 < sizeof(hex)) {
        if ((*p >= '0' && *p <= '9') ||
            (*p >= 'a' && *p <= 'f') ||
            (*p >= 'A' && *p <= 'F')) {
            hex[hlen++] = *p;
        } else if (*p == '\n' && p[1] && p[1] != ' ' && p[1] != '\t') {
            break;
        }
        p++;
    }
    hex[hlen] = '\0';
    return tu_hex_decode(hex, out, cap, out_len);
}

static int import_openssl_sm2_pem(const char *priv_path, CryptoKey **key_out)
{
    char cmd[4096];
    char text_path[512];
    uint8_t *text = NULL;
    size_t text_len = 0;
    CryptoEccKeyBlob blob;
    int rc;

    tpath(text_path, sizeof(text_path), "sm2_openssl.txt");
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
    text = (uint8_t *)realloc(text, text_len + 1);
    if (text == NULL)
        return -1;
    text[text_len] = '\0';

    memset(&blob, 0, sizeof(blob));
    blob.algorithm = AsymmetricSM2;
    {
        uint8_t pub[80];
        size_t pub_len = 0;

        if (parse_hex_field((char *)text, "priv:", blob.d, sizeof(blob.d),
                            &blob.d_len) != 0 ||
            parse_hex_field((char *)text, "pub:", pub, sizeof(pub),
                            &pub_len) != 0) {
            free(text);
            return -1;
        }
        free(text);

        if (pub_len == 65 && pub[0] == 0x04) {
            memcpy(blob.qx, pub + 1, 32);
            memcpy(blob.qy, pub + 33, 32);
            blob.qx_len = 32;
            blob.qy_len = 32;
        } else if (pub_len == 64) {
            memcpy(blob.qx, pub, 32);
            memcpy(blob.qy, pub + 32, 32);
            blob.qx_len = 32;
            blob.qy_len = 32;
        } else {
            return -1;
        }
    }
    blob.has_private = 1;
    rc = crypto_key_import_ecc(&blob, key_out);
    return rc == CryptoOK ? 0 : -1;
}

TEST(sm2, openssl_sign_verify_interop)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = MSG;
    uint8_t sig[64];
    uint8_t der[128];
    uint8_t *der_buf = NULL;
    size_t der_len = 0;
    size_t sig_len = 0;
    char priv[512], pub[512], msgp[512], sigp[512], cmd[4096];

    if (!tu_has_openssl())
        TEST_SKIP("openssl 不可用");

    tpath(priv, sizeof(priv), "sm2_ossl_priv.pem");
    tpath(pub, sizeof(pub), "sm2_ossl_pub.pem");
    tpath(msgp, sizeof(msgp), "sm2_msg.bin");
    tpath(sigp, sizeof(sigp), "sm2_sig.der");

    snprintf(cmd, sizeof(cmd),
             "openssl genpkey -algorithm SM2 -out \"%s\"", priv);
    if (!tu_run(cmd))
        TEST_SKIP("openssl 不支持 SM2");
    snprintf(cmd, sizeof(cmd),
             "openssl pkey -in \"%s\" -pubout -out \"%s\"", priv, pub);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(import_openssl_sm2_pem(priv, &key) == 0);

    crypto_signature_params_init(&params);
    params.scheme = SignatureSM2;
    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    CHECK(tu_write_file(msgp, msg, sizeof(msg) - 1) == 0);
    /* OpenSSL 3.x 默认 distid 为空，互通时显式使用国标默认 ID */
    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -sign -inkey \"%s\" -rawin -in \"%s\" -out \"%s\" "
             "-pkeyopt distid:1234567812345678",
             priv, msgp, sigp);
    CHECK_MSG(tu_run(cmd), cmd);
    CHECK(tu_read_file(sigp, &der_buf, &der_len) == 0);
    CHECK(tu_ecdsa_der_to_raw(der_buf, der_len, 32, sig, sizeof(sig),
                              &sig_len) == 0);
    free(der_buf);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1, sig, sig_len));

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig, sizeof(sig), &sig_len));
    CHECK(tu_ecdsa_raw_to_der(sig, sig_len, der, sizeof(der), &der_len) == 0);
    CHECK(tu_write_file(sigp, der, der_len) == 0);
    snprintf(cmd, sizeof(cmd),
             "openssl pkeyutl -verify -pubin -inkey \"%s\" -rawin "
             "-in \"%s\" -sigfile \"%s\" -pkeyopt distid:1234567812345678",
             pub, msgp, sigp);
    CHECK_MSG(tu_run(cmd), cmd);

    crypto_key_free(key);
}

/* d = n-1 时 (1+d) 不可逆，标准要求 d ∈ [1, n-2]；公钥取 -G 使点校验本身能通过 */
TEST(sm2, import_rejects_n_minus_1)
{
    const EccCurve *c = ecc_curve_by_algorithm(AsymmetricSM2);
    CryptoEccKeyBlob b;
    CryptoKey *k = NULL;
    Bn t;

    memset(&b, 0, sizeof(b));
    b.algorithm = AsymmetricSM2;
    b.has_private = 1;
    b.d_len = b.qx_len = b.qy_len = 32;
    CHECK(bn_sub_u32(&t, &c->n, 1) == 0);
    CHECK(bn_to_bytes(&t, b.d, 32) == 0);
    CHECK(bn_to_bytes(&c->gx, b.qx, 32) == 0);
    CHECK(bn_sub(&t, &c->p, &c->gy) == 0);
    CHECK(bn_to_bytes(&t, b.qy, 32) == 0);
    CHECK_ERR(crypto_key_import_ecc(&b, &k), CryptoErrKey);
}
