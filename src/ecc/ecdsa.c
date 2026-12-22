#include "ecc/ecc.h"
#include "ecc/fe256.h"
#include "ecc/fe384.h"
#include "ecc/fe521.h"

#include "common/ct.h"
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

/* 阶域乘法：输入/输出均为普通域；中间可链式复用 Montgomery 形式 */
static void order_to(Bn *rm, const Bn *a, const EccCurve *curve)
{
    mont_to(rm, a, &curve->order_mont);
}

static void order_from(Bn *r, const Bn *rm, const EccCurve *curve)
{
    mont_from(r, rm, &curve->order_mont);
}

static void order_mul_m(Bn *rm, const Bn *am, const Bn *bm, const EccCurve *curve)
{
    mont_mul(rm, am, bm, &curve->order_mont);
}

int ecc_sign(const EccKey *key, DigestAlgorithm digest,
             const uint8_t *msg, size_t msg_len,
             uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    const DigestSpec *spec;
    const EccCurve *curve;
    uint8_t hash[64];
    Bn e, k, r, s, kin;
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
    /* e 公开；先约到 [0, n)，后面与 r·d 的模加才能用常数时间版本 */
    if (bn_cmp(&e, &curve->n) >= 0 && bn_mod(&e, &e, &curve->n) != 0)
        return CryptoErrInternal;

    for (attempt = 0; attempt < 128; attempt++) {
        if (bn_random_below(&k, &curve->n) != CryptoOK) {
            rc = CryptoErrRandom;
            goto done;
        }
        if (bn_is_zero(&k))
            continue;
        CL_CT_SECRET(k.limb, sizeof(k.limb));

        if (fe256_curve_ok(curve)) {
            rc = fe256_point_mul_g_xy(&rx, &ry, &k, curve);
        } else if (fe384_curve_ok(curve)) {
            rc = fe384_point_mul_g_xy(&rx, &ry, &k, curve);
        } else if (fe521_curve_ok(curve)) {
            rc = fe521_point_mul_g_xy(&rx, &ry, &k, curve);
        } else {
            rc = ecc_point_mul_g(&R, &k, curve);
            if (rc == CryptoOK &&
                ecc_point_to_affine(&rx, &ry, &R, curve) != CryptoOK)
                rc = CryptoErrInternal;
        }
        if (rc != CryptoOK)
            goto done;
        CL_CT_PUBLIC(&rx, sizeof(rx)); /* r = x mod n 会随签名公开 */
        if (fe256_curve_ok(curve)) {
            if (fe256_reduce_to_order(&r, &rx, curve) != 0) {
                rc = CryptoErrInternal;
                goto done;
            }
        } else if (fe384_curve_ok(curve)) {
            if (fe384_reduce_to_order(&r, &rx, curve) != 0) {
                rc = CryptoErrInternal;
                goto done;
            }
        } else if (fe521_curve_ok(curve)) {
            if (fe521_reduce_to_order(&r, &rx, curve) != 0) {
                rc = CryptoErrInternal;
                goto done;
            }
        } else if (bn_mod(&r, &rx, &curve->n) != 0) {
            rc = CryptoErrInternal;
            goto done;
        }
        if (bn_is_zero(&r))
            continue;

        if (fe256_curve_ok(curve)) {
            if (fe256_order_inv(&kin, &k, curve) != 0) {
                rc = CryptoErrInternal;
                goto done;
            }
        } else if (fe384_curve_ok(curve)) {
            if (fe384_order_inv(&kin, &k, curve) != 0) {
                rc = CryptoErrInternal;
                goto done;
            }
        } else if (fe521_curve_ok(curve)) {
            if (fe521_order_inv(&kin, &k, curve) != 0) {
                rc = CryptoErrInternal;
                goto done;
            }
        } else if (bn_mod_inverse(&kin, &k, &curve->n) != 0) {
            rc = CryptoErrInternal;
            goto done;
        }
        if (fe256_curve_ok(curve)) {
            Bn rd, t;

            /* s = k^{-1}·(e + r·d) mod n；P-256 走紧凑 ord_mul */
            if (fe256_order_mul(&rd, &r, &key->d, curve) != 0 ||
                fe256_order_add(&t, &e, &rd, curve) != 0 ||
                fe256_order_mul(&s, &kin, &t, curve) != 0) {
                rc = CryptoErrInternal;
                goto done;
            }
            cl_secure_zero(&rd, sizeof(rd));
            cl_secure_zero(&t, sizeof(t));
        } else {
            Bn rm, dm, em, kinm, tmpm, sm;

            order_to(&rm, &r, curve);
            order_to(&dm, &key->d, curve);
            order_mul_m(&tmpm, &rm, &dm, curve);
            order_to(&em, &e, curve);
            mont_add(&tmpm, &tmpm, &em, &curve->order_mont);
            order_to(&kinm, &kin, curve);
            order_mul_m(&sm, &kinm, &tmpm, curve);
            order_from(&s, &sm, curve);
            cl_secure_zero(&dm, sizeof(dm));
            cl_secure_zero(&tmpm, sizeof(tmpm));
            cl_secure_zero(&kinm, sizeof(kinm));
        }
        if (bn_is_zero(&s))
            continue;

        if (bn_to_bytes(&r, sig, flen) != 0 ||
            bn_to_bytes(&s, sig + flen, flen) != 0) {
            rc = CryptoErrInternal;
            goto done;
        }

        rc = CryptoOK;
        goto done;
    }
    rc = CryptoErrInternal;

done:
    cl_secure_zero(&k, sizeof(k));
    cl_secure_zero(&kin, sizeof(kin));
    cl_secure_zero(hash, sizeof(hash));
    return rc;
}

int ecc_verify(const EccKey *key, DigestAlgorithm digest,
               const uint8_t *msg, size_t msg_len,
               const uint8_t *sig, size_t sig_len)
{
    const DigestSpec *spec;
    const EccCurve *curve;
    uint8_t hash[64];
    Bn e, r, s, w, u1, u2, rx, ry, vr;
    EccPoint sum;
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

    if (fe256_curve_ok(curve)) {
        if (fe256_order_inv(&w, &s, curve) != 0)
            return CryptoErrAuth;
    } else if (fe384_curve_ok(curve)) {
        if (fe384_order_inv(&w, &s, curve) != 0)
            return CryptoErrAuth;
    } else if (fe521_curve_ok(curve)) {
        if (fe521_order_inv(&w, &s, curve) != 0)
            return CryptoErrAuth;
    } else if (bn_mod_inverse(&w, &s, &curve->n) != 0) {
        return CryptoErrAuth;
    }
    if (fe256_curve_ok(curve)) {
        if (fe256_order_mul(&u1, &e, &w, curve) != 0 ||
            fe256_order_mul(&u2, &r, &w, curve) != 0)
            return CryptoErrAuth;
    } else {
        Bn em, wm, rm, u1m, u2m;

        order_to(&em, &e, curve);
        order_to(&wm, &w, curve);
        order_to(&rm, &r, curve);
        order_mul_m(&u1m, &em, &wm, curve);
        order_mul_m(&u2m, &rm, &wm, curve);
        order_from(&u1, &u1m, curve);
        order_from(&u2, &u2m, curve);
    }

    if (fe256_curve_ok(curve)) {
        if (fe256_mul2_g_key(&sum, &u1, &u2, key, curve) != CryptoOK)
            return CryptoErrAuth;
    } else if (fe384_curve_ok(curve)) {
        if (fe384_mul2_g_key(&sum, &u1, &u2, key, curve) != CryptoOK)
            return CryptoErrAuth;
    } else if (fe521_curve_ok(curve)) {
        if (fe521_mul2_g_key(&sum, &u1, &u2, key, curve) != CryptoOK)
            return CryptoErrAuth;
    } else {
        EccPoint g;

        bn_copy(&g.x, &curve->gx);
        bn_copy(&g.y, &curve->gy);
        bn_set_u32(&g.z, 1);
        if (ecc_point_mul2(&sum, &u1, &g, &u2, &key->pub, curve) != CryptoOK)
            return CryptoErrAuth;
    }
    if (ecc_point_is_infinity(&sum))
        return CryptoErrAuth;
    if (ecc_point_to_affine(&rx, &ry, &sum, curve) != CryptoOK)
        return CryptoErrAuth;
    if (fe256_curve_ok(curve)) {
        if (fe256_reduce_to_order(&vr, &rx, curve) != 0)
            return CryptoErrAuth;
    } else if (fe384_curve_ok(curve)) {
        if (fe384_reduce_to_order(&vr, &rx, curve) != 0)
            return CryptoErrAuth;
    } else if (fe521_curve_ok(curve)) {
        if (fe521_reduce_to_order(&vr, &rx, curve) != 0)
            return CryptoErrAuth;
    } else if (bn_mod(&vr, &rx, &curve->n) != 0) {
        return CryptoErrAuth;
    }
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

    if (fe256_curve_ok(my_private->curve)) {
        rc = fe256_point_mul_x_key(&x, &my_private->d, peer_public,
                                   my_private->curve);
        if (rc != CryptoOK)
            return rc;
    } else if (fe384_curve_ok(my_private->curve)) {
        rc = fe384_point_mul_x_key(&x, &my_private->d, peer_public,
                                   my_private->curve);
        if (rc != CryptoOK)
            return rc;
    } else if (fe521_curve_ok(my_private->curve)) {
        rc = fe521_point_mul_x_key(&x, &my_private->d, peer_public,
                                   my_private->curve);
        if (rc != CryptoOK)
            return rc;
    } else {
        rc = ecc_point_mul(&shared, &my_private->d, &peer_public->pub,
                           my_private->curve);
        if (rc != CryptoOK)
            return rc;
        if (ecc_point_is_infinity(&shared))
            return CryptoErrKey;
        if (ecc_point_to_affine(&x, &y, &shared, my_private->curve) != CryptoOK)
            return CryptoErrInternal;
        cl_secure_zero(&shared, sizeof(shared));
        cl_secure_zero(&y, sizeof(y));
    }
    rc = bn_to_bytes(&x, secret, flen) != 0 ? CryptoErrInternal : CryptoOK;
    cl_secure_zero(&x, sizeof(x));
    return rc;
}
