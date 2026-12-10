#include "ecc/ecc.h"

#include "common/mem.h"
#include "digest/digest_internal.h"

#include <string.h>

static void hash_msg(const DigestSpec *spec, const uint8_t *msg, size_t msg_len,
                     uint8_t *out)
{
    DigestCtx ctx;

    spec->init(&ctx);
    spec->update(&ctx, msg, msg_len);
    spec->final(&ctx, out);
}

/* 将摘要解释为整数并按位截断到曲线阶位长 (FIPS 186-4) */
static int digest_to_int(Bn *out, const uint8_t *hash, size_t hash_len,
                         const EccCurve *curve)
{
    int order_bits = bn_bitlen(&curve->n);
    int hash_bits;
    int shift;

    if (order_bits <= 0 || hash_len == 0)
        return CryptoErrInternal;
    if (bn_from_bytes(out, hash, hash_len) != 0)
        return CryptoErrInternal;

    hash_bits = (int)hash_len * 8;
    for (shift = hash_bits - order_bits; shift > 0; shift--)
        bn_shr1(out, out);
    return CryptoOK;
}

static int bn_mod_mul(Bn *r, const Bn *a, const Bn *b, const Bn *m)
{
    Bn t;

    if (bn_mul(&t, a, b) != 0)
        return -1;
    return bn_mod(r, &t, m);
}

int ecc_sign(const EccKey *key, DigestAlgorithm digest,
             const uint8_t *msg, size_t msg_len,
             uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    const DigestSpec *spec;
    const EccCurve *curve;
    uint8_t hash[64];
    Bn e, k, r, s, tmp, kin;
    EccPoint R;
    Bn rx, ry;
    size_t flen;
    int attempt;
    int rc;

    if (key == NULL || sig == NULL || sig_len == NULL || key->curve == NULL)
        return CryptoErrParam;
    if (!key->has_private)
        return CryptoErrKey;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;

    curve = key->curve;
    flen = curve->field_len;
    *sig_len = 2 * flen;
    if (sig_cap < *sig_len)
        return CryptoErrSize;

    spec = digest_spec_for(digest);
    if (spec == NULL)
        return CryptoErrAlgo;
    hash_msg(spec, msg, msg_len, hash);
    rc = digest_to_int(&e, hash, spec->digest_size, curve);
    if (rc != CryptoOK)
        return rc;

    for (attempt = 0; attempt < 128; attempt++) {
        if (bn_random_below(&k, &curve->n) != CryptoOK)
            return CryptoErrRandom;
        if (bn_is_zero(&k))
            continue;

        rc = ecc_point_mul_g(&R, &k, curve);
        if (rc != CryptoOK)
            return rc;
        if (ecc_point_to_affine(&rx, &ry, &R, curve) != CryptoOK)
            return CryptoErrInternal;
        if (bn_mod(&r, &rx, &curve->n) != 0)
            return CryptoErrInternal;
        if (bn_is_zero(&r))
            continue;

        if (bn_mod_inverse(&kin, &k, &curve->n) != 0)
            return CryptoErrInternal;
        if (bn_mod_mul(&tmp, &r, &key->d, &curve->n) != 0)
            return CryptoErrInternal;
        bn_add_mod(&tmp, &tmp, &e, &curve->n);
        if (bn_mod_mul(&s, &kin, &tmp, &curve->n) != 0)
            return CryptoErrInternal;
        if (bn_is_zero(&s))
            continue;

        if (bn_to_bytes(&r, sig, flen) != 0 ||
            bn_to_bytes(&s, sig + flen, flen) != 0)
            return CryptoErrInternal;

        cl_secure_zero(&k, sizeof(k));
        cl_secure_zero(&kin, sizeof(kin));
        cl_secure_zero(hash, sizeof(hash));
        return CryptoOK;
    }

    return CryptoErrInternal;
}

int ecc_verify(const EccKey *key, DigestAlgorithm digest,
               const uint8_t *msg, size_t msg_len,
               const uint8_t *sig, size_t sig_len)
{
    const DigestSpec *spec;
    const EccCurve *curve;
    uint8_t hash[64];
    Bn e, r, s, w, u1, u2, rx, ry, vr;
    EccPoint p1, p2, sum;
    size_t flen;
    int rc;

    if (key == NULL || sig == NULL || key->curve == NULL)
        return CryptoErrParam;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;

    curve = key->curve;
    flen = curve->field_len;
    if (sig_len != 2 * flen)
        return CryptoErrAuth;

    if (bn_from_bytes(&r, sig, flen) != 0 ||
        bn_from_bytes(&s, sig + flen, flen) != 0)
        return CryptoErrAuth;
    if (bn_is_zero(&r) || bn_is_zero(&s) ||
        bn_cmp(&r, &curve->n) >= 0 || bn_cmp(&s, &curve->n) >= 0)
        return CryptoErrAuth;

    spec = digest_spec_for(digest);
    if (spec == NULL)
        return CryptoErrAlgo;
    hash_msg(spec, msg, msg_len, hash);
    rc = digest_to_int(&e, hash, spec->digest_size, curve);
    if (rc != CryptoOK)
        return CryptoErrAuth;

    if (bn_mod_inverse(&w, &s, &curve->n) != 0)
        return CryptoErrAuth;
    if (bn_mod_mul(&u1, &e, &w, &curve->n) != 0 ||
        bn_mod_mul(&u2, &r, &w, &curve->n) != 0)
        return CryptoErrAuth;

    if (ecc_point_mul_g(&p1, &u1, curve) != CryptoOK ||
        ecc_point_mul(&p2, &u2, &key->pub, curve) != CryptoOK ||
        ecc_point_add(&sum, &p1, &p2, curve) != CryptoOK)
        return CryptoErrAuth;
    if (ecc_point_is_infinity(&sum))
        return CryptoErrAuth;
    if (ecc_point_to_affine(&rx, &ry, &sum, curve) != CryptoOK)
        return CryptoErrAuth;
    if (bn_mod(&vr, &rx, &curve->n) != 0)
        return CryptoErrAuth;
    if (bn_cmp(&vr, &r) != 0)
        return CryptoErrAuth;
    return CryptoOK;
}

int ecc_agree(const EccKey *my_private, const EccKey *peer_public,
              uint8_t *secret, size_t secret_cap, size_t *secret_len)
{
    EccPoint shared;
    Bn x, y;
    size_t flen;
    int rc;

    if (my_private == NULL || peer_public == NULL || secret == NULL ||
        secret_len == NULL)
        return CryptoErrParam;
    if (!my_private->has_private)
        return CryptoErrKey;
    if (my_private->curve == NULL || peer_public->curve == NULL)
        return CryptoErrKey;
    if (my_private->curve != peer_public->curve)
        return CryptoErrKey;

    flen = my_private->curve->field_len;
    *secret_len = flen;
    if (secret_cap < flen)
        return CryptoErrSize;

    rc = ecc_point_mul(&shared, &my_private->d, &peer_public->pub,
                       my_private->curve);
    if (rc != CryptoOK)
        return rc;
    if (ecc_point_is_infinity(&shared))
        return CryptoErrKey;
    if (ecc_point_to_affine(&x, &y, &shared, my_private->curve) != CryptoOK)
        return CryptoErrInternal;
    if (bn_to_bytes(&x, secret, flen) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}
