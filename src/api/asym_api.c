#include "cryptolib.h"

#include "common/mem.h"
#include "curve25519/curve25519.h"
#include "ecc/ecc.h"
#include "rsa/rsa.h"
#include "sm2/sm2.h"

#include <stdlib.h>
#include <string.h>

typedef enum {
    KeyKindNone = 0,
    KeyKindRsa = 1,
    KeyKindEcc = 2,
    KeyKindC25519 = 3
} KeyKind;

struct CryptoKey {
    AsymmetricAlgorithm algorithm;
    uint32_t bits;
    KeyKind kind;
    union {
        RsaKey rsa;
        EccKey ecc;
        C25519Key c25519;
    } u;
};

static uint32_t default_rsa_bits(AsymmetricAlgorithm algorithm)
{
    switch (algorithm) {
    case AsymmetricRSA1024:
        return 1024;
    case AsymmetricRSA2048:
        return 2048;
    case AsymmetricRSA3072:
        return 3072;
    case AsymmetricRSA4096:
        return 4096;
    default:
        return 0;
    }
}

static AsymmetricAlgorithm rsa_algorithm_for_bits(uint32_t bits)
{
    if (bits >= 4096)
        return AsymmetricRSA4096;
    if (bits >= 3072)
        return AsymmetricRSA3072;
    if (bits >= 2048)
        return AsymmetricRSA2048;
    return AsymmetricRSA1024;
}

static int is_ecc_algorithm(AsymmetricAlgorithm algorithm)
{
    return algorithm == AsymmetricECC256 || algorithm == AsymmetricECC384 ||
           algorithm == AsymmetricECC512 || algorithm == AsymmetricSM2;
}

static int is_c25519_algorithm(AsymmetricAlgorithm algorithm)
{
    return algorithm == AsymmetricEd25519 || algorithm == AsymmetricX25519;
}

/* 联合体按 RsaKey≈16KB 定长；ECC/C25519 只清自己的成员，避免每次扫整包。 */
static CryptoKey *crypto_key_alloc(void)
{
    CryptoKey *key = (CryptoKey *)malloc(sizeof(*key));

    if (key == NULL)
        return NULL;
    key->algorithm = AsymmetricNone;
    key->bits = 0;
    key->kind = KeyKindNone;
    return key;
}

int crypto_key_generate(AsymmetricAlgorithm algorithm, uint32_t bits,
                        CryptoKey **key_out)
{
    CryptoKey *key;
    int rc;

    if (key_out == NULL)
        return CryptoErrParam;
    *key_out = NULL;

    key = crypto_key_alloc();
    if (key == NULL)
        return CryptoErrInternal;

    if (is_ecc_algorithm(algorithm)) {
        const EccCurve *curve = ecc_curve_by_algorithm(algorithm);

        if (curve == NULL) {
            free(key);
            return CryptoErrAlgo;
        }
        if (bits != 0 && bits != curve->bits &&
            !(algorithm == AsymmetricECC512 && bits == 512)) {
            free(key);
            return CryptoErrParam;
        }
        memset(&key->u.ecc, 0, sizeof(key->u.ecc));
        rc = ecc_generate(&key->u.ecc, algorithm);
        if (rc != CryptoOK) {
            free(key);
            return rc;
        }
        key->kind = KeyKindEcc;
        key->algorithm = algorithm;
        key->bits = curve->bits;
        *key_out = key;
        return CryptoOK;
    }

    if (is_c25519_algorithm(algorithm)) {
        if (bits != 0 && bits != 255 && bits != 256) {
            free(key);
            return CryptoErrParam;
        }
        memset(&key->u.c25519, 0, sizeof(key->u.c25519));
        rc = c25519_generate(&key->u.c25519, algorithm);
        if (rc != CryptoOK) {
            free(key);
            return rc;
        }
        key->kind = KeyKindC25519;
        key->algorithm = algorithm;
        key->bits = 255;
        *key_out = key;
        return CryptoOK;
    }

    {
        uint32_t rsa_bits = default_rsa_bits(algorithm);

        if (rsa_bits == 0) {
            free(key);
            return CryptoErrNotSupported;
        }
        if (bits == 0)
            bits = rsa_bits;

        memset(&key->u.rsa, 0, sizeof(key->u.rsa));
        rc = rsa_generate(&key->u.rsa, bits);
        if (rc != CryptoOK) {
            free(key);
            return rc;
        }
        key->kind = KeyKindRsa;
        key->algorithm = rsa_algorithm_for_bits(key->u.rsa.bits);
        key->bits = key->u.rsa.bits;
        *key_out = key;
        return CryptoOK;
    }
}

int crypto_key_import_rsa(const CryptoRsaKeyBlob *blob, CryptoKey **key_out)
{
    CryptoKey *key;
    int rc;

    if (blob == NULL || key_out == NULL)
        return CryptoErrParam;
    *key_out = NULL;

    key = (CryptoKey *)calloc(1, sizeof(*key));
    if (key == NULL)
        return CryptoErrInternal;

    rc = rsa_import_blob(blob, &key->u.rsa);
    if (rc != CryptoOK) {
        cl_secure_zero(key, sizeof(*key)); /* 可能已载入部分私钥 */
        free(key);
        return rc;
    }

    key->kind = KeyKindRsa;
    key->bits = key->u.rsa.bits;
    key->algorithm = rsa_algorithm_for_bits(key->bits);
    *key_out = key;
    return CryptoOK;
}

int crypto_key_export_rsa(const CryptoKey *key, int is_private,
                          CryptoRsaKeyBlob *blob_out)
{
    if (key == NULL || blob_out == NULL)
        return CryptoErrParam;
    if (key->kind != KeyKindRsa)
        return CryptoErrKey;
    return rsa_export_blob(&key->u.rsa, is_private, blob_out);
}

int crypto_key_import_ecc(const CryptoEccKeyBlob *blob, CryptoKey **key_out)
{
    CryptoKey *key;
    int rc;

    if (blob == NULL || key_out == NULL)
        return CryptoErrParam;
    *key_out = NULL;

    key = (CryptoKey *)calloc(1, sizeof(*key));
    if (key == NULL)
        return CryptoErrInternal;

    if (is_c25519_algorithm(blob->algorithm)) {
        rc = c25519_import_blob(blob, &key->u.c25519);
        if (rc != CryptoOK) {
            cl_secure_zero(key, sizeof(*key));
            free(key);
            return rc;
        }
        key->kind = KeyKindC25519;
        key->algorithm = blob->algorithm;
        key->bits = 255;
        *key_out = key;
        return CryptoOK;
    }

    rc = ecc_import_blob(blob, &key->u.ecc);
    if (rc != CryptoOK) {
        cl_secure_zero(key, sizeof(*key));
        free(key);
        return rc;
    }

    key->kind = KeyKindEcc;
    key->algorithm = blob->algorithm;
    key->bits = key->u.ecc.curve->bits;
    *key_out = key;
    return CryptoOK;
}

int crypto_key_export_ecc(const CryptoKey *key, int is_private,
                          CryptoEccKeyBlob *blob_out)
{
    if (key == NULL || blob_out == NULL)
        return CryptoErrParam;
    if (key->kind == KeyKindC25519)
        return c25519_export_blob(&key->u.c25519, is_private, blob_out);
    if (key->kind != KeyKindEcc)
        return CryptoErrKey;
    return ecc_export_blob(&key->u.ecc, is_private, blob_out);
}

void crypto_key_free(CryptoKey *key)
{
    if (key == NULL)
        return;
    if (key->kind == KeyKindEcc) {
        ecc_key_clear(&key->u.ecc);
        cl_secure_zero(&key->u.ecc, sizeof(key->u.ecc));
    } else if (key->kind == KeyKindRsa) {
        cl_secure_zero(&key->u.rsa, sizeof(key->u.rsa));
    } else if (key->kind == KeyKindC25519) {
        cl_secure_zero(&key->u.c25519, sizeof(key->u.c25519));
    }
    key->algorithm = AsymmetricNone;
    key->bits = 0;
    key->kind = KeyKindNone;
    free(key);
}

AsymmetricAlgorithm crypto_key_algorithm(const CryptoKey *key)
{
    return key == NULL ? AsymmetricNone : key->algorithm;
}

size_t crypto_key_bits(const CryptoKey *key)
{
    return key == NULL ? 0 : key->bits;
}

void crypto_signature_params_init(SignatureParams *params)
{
    if (params == NULL)
        return;
    memset(params, 0, sizeof(*params));
    params->digest = DigestSHA256;
    params->scheme = SignatureAuto;
}

void crypto_asymmetric_encrypt_params_init(AsymmetricEncryptParams *params)
{
    if (params == NULL)
        return;
    memset(params, 0, sizeof(*params));
    params->padding = AsymmetricPaddingAuto;
    params->oaep_digest = DigestSHA256;
}

static SignatureScheme resolve_scheme(const CryptoKey *key,
                                      SignatureScheme scheme)
{
    if (scheme != SignatureAuto)
        return scheme;
    switch (key->algorithm) {
    case AsymmetricRSA1024:
    case AsymmetricRSA2048:
    case AsymmetricRSA3072:
    case AsymmetricRSA4096:
        return SignaturePKCS1v15;
    case AsymmetricSM2:
        return SignatureSM2;
    case AsymmetricEd25519:
        return SignatureEd25519;
    case AsymmetricECC256:
    case AsymmetricECC384:
    case AsymmetricECC512:
        return SignatureECDSA;
    default:
        return SignatureAuto;
    }
}

int crypto_sign(const CryptoKey *key, const SignatureParams *params,
                const void *msg, size_t msg_len,
                void *sig, size_t sig_cap, size_t *sig_len)
{
    SignatureParams defaults;
    DigestAlgorithm digest;
    SignatureScheme scheme;
    uint32_t salt_len;

    if (key == NULL || sig == NULL || sig_len == NULL)
        return CryptoErrParam;

    if (params != NULL)
        defaults = *params;
    else
        crypto_signature_params_init(&defaults);

    digest = defaults.digest == DigestNone ? DigestSHA256 : defaults.digest;
    scheme = resolve_scheme(key, defaults.scheme);
    salt_len = defaults.salt_len;

    if (scheme == SignaturePKCS1v15 || scheme == SignaturePSS) {
        if (key->kind != KeyKindRsa)
            return CryptoErrKey;
        return rsa_sign_msg(&key->u.rsa, scheme, digest, salt_len,
                            (const uint8_t *)msg, msg_len,
                            (uint8_t *)sig, sig_cap, sig_len);
    }
    if (scheme == SignatureECDSA) {
        if (key->kind != KeyKindEcc)
            return CryptoErrKey;
        return ecc_sign(&key->u.ecc, digest, (const uint8_t *)msg, msg_len,
                        (uint8_t *)sig, sig_cap, sig_len);
    }
    if (scheme == SignatureSM2) {
        if (key->kind != KeyKindEcc || key->algorithm != AsymmetricSM2)
            return CryptoErrKey;
        return sm2_sign(&key->u.ecc, defaults.user_id, defaults.user_id_len,
                        (const uint8_t *)msg, msg_len,
                        (uint8_t *)sig, sig_cap, sig_len);
    }
    if (scheme == SignatureEd25519) {
        if (key->kind != KeyKindC25519 || key->algorithm != AsymmetricEd25519)
            return CryptoErrKey;
        return ed25519_sign(&key->u.c25519, (const uint8_t *)msg, msg_len,
                            (uint8_t *)sig, sig_cap, sig_len);
    }
    return CryptoErrNotSupported;
}

int crypto_verify(const CryptoKey *key, const SignatureParams *params,
                  const void *msg, size_t msg_len,
                  const void *sig, size_t sig_len)
{
    SignatureParams defaults;
    DigestAlgorithm digest;
    SignatureScheme scheme;
    uint32_t salt_len;

    if (key == NULL || sig == NULL)
        return CryptoErrParam;

    if (params != NULL)
        defaults = *params;
    else
        crypto_signature_params_init(&defaults);

    digest = defaults.digest == DigestNone ? DigestSHA256 : defaults.digest;
    scheme = resolve_scheme(key, defaults.scheme);
    salt_len = defaults.salt_len;

    if (scheme == SignaturePKCS1v15 || scheme == SignaturePSS) {
        if (key->kind != KeyKindRsa)
            return CryptoErrKey;
        return rsa_verify_msg(&key->u.rsa, scheme, digest, salt_len,
                              (const uint8_t *)msg, msg_len,
                              (const uint8_t *)sig, sig_len);
    }
    if (scheme == SignatureECDSA) {
        if (key->kind != KeyKindEcc)
            return CryptoErrKey;
        return ecc_verify(&key->u.ecc, digest, (const uint8_t *)msg, msg_len,
                          (const uint8_t *)sig, sig_len);
    }
    if (scheme == SignatureSM2) {
        if (key->kind != KeyKindEcc || key->algorithm != AsymmetricSM2)
            return CryptoErrKey;
        return sm2_verify(&key->u.ecc, defaults.user_id, defaults.user_id_len,
                          (const uint8_t *)msg, msg_len,
                          (const uint8_t *)sig, sig_len);
    }
    if (scheme == SignatureEd25519) {
        if (key->kind != KeyKindC25519 || key->algorithm != AsymmetricEd25519)
            return CryptoErrKey;
        return ed25519_verify(&key->u.c25519, (const uint8_t *)msg, msg_len,
                              (const uint8_t *)sig, sig_len);
    }
    return CryptoErrNotSupported;
}

int crypto_public_encrypt(const CryptoKey *key,
                          const AsymmetricEncryptParams *params,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len)
{
    AsymmetricEncryptParams defaults;
    AsymmetricPadding padding;
    DigestAlgorithm digest;

    if (key == NULL || out == NULL || out_len == NULL)
        return CryptoErrParam;

    if (params != NULL)
        defaults = *params;
    else
        crypto_asymmetric_encrypt_params_init(&defaults);

    if (key->kind == KeyKindEcc && key->algorithm == AsymmetricSM2) {
        padding = defaults.padding == AsymmetricPaddingAuto
                      ? AsymmetricPaddingSM2
                      : defaults.padding;
        if (padding != AsymmetricPaddingSM2)
            return CryptoErrParam;
        return sm2_encrypt(&key->u.ecc, (const uint8_t *)in, in_len,
                           (uint8_t *)out, out_cap, out_len);
    }

    if (key->kind != KeyKindRsa)
        return CryptoErrNotSupported;

    padding = defaults.padding == AsymmetricPaddingAuto
                  ? AsymmetricPaddingPKCS1v15
                  : defaults.padding;
    digest = defaults.oaep_digest == DigestNone ? DigestSHA256
                                                : defaults.oaep_digest;

    if (padding == AsymmetricPaddingSM2)
        return CryptoErrNotSupported;

    return rsa_encrypt_msg(&key->u.rsa, padding, digest,
                           defaults.label, defaults.label_len,
                           (const uint8_t *)in, in_len,
                           (uint8_t *)out, out_cap, out_len);
}

int crypto_private_decrypt(const CryptoKey *key,
                           const AsymmetricEncryptParams *params,
                           const void *in, size_t in_len,
                           void *out, size_t out_cap, size_t *out_len)
{
    AsymmetricEncryptParams defaults;
    AsymmetricPadding padding;
    DigestAlgorithm digest;

    if (key == NULL || in == NULL || out == NULL || out_len == NULL)
        return CryptoErrParam;

    if (params != NULL)
        defaults = *params;
    else
        crypto_asymmetric_encrypt_params_init(&defaults);

    if (key->kind == KeyKindEcc && key->algorithm == AsymmetricSM2) {
        padding = defaults.padding == AsymmetricPaddingAuto
                      ? AsymmetricPaddingSM2
                      : defaults.padding;
        if (padding != AsymmetricPaddingSM2)
            return CryptoErrParam;
        return sm2_decrypt(&key->u.ecc, (const uint8_t *)in, in_len,
                           (uint8_t *)out, out_cap, out_len);
    }

    if (key->kind != KeyKindRsa)
        return CryptoErrNotSupported;

    padding = defaults.padding == AsymmetricPaddingAuto
                  ? AsymmetricPaddingPKCS1v15
                  : defaults.padding;
    digest = defaults.oaep_digest == DigestNone ? DigestSHA256
                                                : defaults.oaep_digest;

    if (padding == AsymmetricPaddingSM2)
        return CryptoErrNotSupported;

    return rsa_decrypt_msg(&key->u.rsa, padding, digest,
                           defaults.label, defaults.label_len,
                           (const uint8_t *)in, in_len,
                           (uint8_t *)out, out_cap, out_len);
}

void crypto_sm2_exchange_params_init(Sm2ExchangeParams *params)
{
    if (params == NULL)
        return;
    memset(params, 0, sizeof(*params));
    params->role = Sm2ExchangeInitiator;
    params->key_len = 16;
}

static int sm2_key_ok(const CryptoKey *key, int need_private)
{
    if (key == NULL || key->kind != KeyKindEcc ||
        key->algorithm != AsymmetricSM2)
        return CryptoErrParam;
    if (need_private && !key->u.ecc.has_private)
        return CryptoErrKey;
    return CryptoOK;
}

int crypto_sm2_exchange(const Sm2ExchangeParams *params,
                        const CryptoKey *self_static,
                        const CryptoKey *self_ephemeral,
                        const CryptoKey *peer_static,
                        const CryptoKey *peer_ephemeral,
                        void *out_key,
                        uint8_t *confirm_out,
                        const uint8_t *peer_confirm,
                        size_t peer_confirm_len)
{
    Sm2ExchangeParams def;
    const Sm2ExchangeParams *p = params;
    int rc;

    if (p == NULL) {
        crypto_sm2_exchange_params_init(&def);
        p = &def;
    }
    if (out_key == NULL || p->key_len == 0)
        return CryptoErrParam;

    rc = sm2_key_ok(self_static, 1);
    if (rc != CryptoOK)
        return rc;
    rc = sm2_key_ok(self_ephemeral, 1);
    if (rc != CryptoOK)
        return rc;
    rc = sm2_key_ok(peer_static, 0);
    if (rc != CryptoOK)
        return rc;
    rc = sm2_key_ok(peer_ephemeral, 0);
    if (rc != CryptoOK)
        return rc;

    return sm2_exchange(p->role,
                        &self_static->u.ecc, &self_ephemeral->u.ecc,
                        &peer_static->u.ecc, &peer_ephemeral->u.ecc,
                        p->self_id, p->self_id_len,
                        p->peer_id, p->peer_id_len,
                        (uint8_t *)out_key, p->key_len,
                        confirm_out, peer_confirm, peer_confirm_len);
}

int crypto_agree(const CryptoKey *my_private, const CryptoKey *peer_public,
                 void *secret, size_t secret_cap, size_t *secret_len)
{
    if (my_private == NULL || peer_public == NULL)
        return CryptoErrParam;
    if (my_private->kind == KeyKindC25519 && peer_public->kind == KeyKindC25519)
        return x25519_agree(&my_private->u.c25519, &peer_public->u.c25519,
                            (uint8_t *)secret, secret_cap, secret_len);
    if (my_private->kind != KeyKindEcc || peer_public->kind != KeyKindEcc)
        return CryptoErrNotSupported;
    return ecc_agree(&my_private->u.ecc, &peer_public->u.ecc,
                     (uint8_t *)secret, secret_cap, secret_len);
}
