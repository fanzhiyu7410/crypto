#include "sm2/sm2.h"

#include "common/common.h"
#include "common/mem.h"
#include "digest/digest_internal.h"
#include "ecc/fe256.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

static const DigestSpec *sm3_spec(void)
{
    return digest_spec_for(DigestSM3);
}

static int bn_mod_mul(Bn *r, const Bn *a, const Bn *b, const Bn *m)
{
    Bn t;

    if (bn_mul(&t, a, b) != 0)
        return -1;
    return bn_mod(r, &t, m);
}

/* 阶 n 上的乘法，走 order_mont，避免 bn_mod 的通用除法。输入须 < n。 */
static int order_mul(Bn *r, const Bn *a, const Bn *b, const EccCurve *curve)
{
    Bn am, bm, rm;

    mont_to(&am, a, &curve->order_mont);
    mont_to(&bm, b, &curve->order_mont);
    mont_mul(&rm, &am, &bm, &curve->order_mont);
    mont_from(r, &rm, &curve->order_mont);
    cl_secure_zero(&am, sizeof(am));
    cl_secure_zero(&bm, sizeof(bm));
    cl_secure_zero(&rm, sizeof(rm));
    return 0;
}

static atomic_flag g_za_lock = ATOMIC_FLAG_INIT;

static void za_lock(void)
{
    while (atomic_flag_test_and_set_explicit(&g_za_lock, memory_order_acquire)) {
    }
}

static void za_unlock(void)
{
    atomic_flag_clear_explicit(&g_za_lock, memory_order_release);
}

static int za_cache_copy(const EccKey *key, const uint8_t *uid, size_t uid_len,
                         uint8_t za[32])
{
    if (!key->sm2_za_ready || (size_t)key->sm2_za_id_len != uid_len ||
        uid_len > sizeof(key->sm2_za_id))
        return 0;
    if (uid_len > 0 && memcmp(key->sm2_za_id, uid, uid_len) != 0)
        return 0;
    memcpy(za, key->sm2_za, 32);
    return 1;
}

static int kdf_sm3(const uint8_t *z, size_t z_len, uint8_t *out, size_t out_len)
{
    DigestCtx ctx;
    const DigestSpec *spec = sm3_spec();
    uint8_t counter[4];
    uint8_t block[32];
    uint32_t ct = 1;
    size_t produced = 0;

    if (out_len == 0)
        return CryptoOK;

    while (produced < out_len) {
        size_t take;

        cl_store_be32(counter, ct);
        spec->init(&ctx);
        spec->update(&ctx, z, z_len);
        spec->update(&ctx, counter, sizeof(counter));
        spec->final(&ctx, block);

        take = out_len - produced;
        if (take > 32)
            take = 32;
        memcpy(out + produced, block, take);
        produced += take;
        ct++;
        if (ct == 0)
            return CryptoErrInternal;
    }
    cl_secure_zero(block, sizeof(block));
    return CryptoOK;
}

static int kdf_is_all_zero(const uint8_t *t, size_t len)
{
    uint8_t acc = 0;
    size_t i;

    for (i = 0; i < len; i++)
        acc |= t[i];
    return acc == 0;
}

static int resolve_user_id(const uint8_t **uid, size_t *uid_len,
                           const uint8_t *user_id, size_t user_id_len)
{
    if (user_id == NULL) {
        *uid = (const uint8_t *)SM2_DEFAULT_USER_ID;
        *uid_len = SM2_DEFAULT_USER_ID_LEN;
        return CryptoOK;
    }
    if (user_id_len > 65535 / 8)
        return CryptoErrParam;
    *uid = user_id;
    *uid_len = user_id_len;
    return CryptoOK;
}

int sm2_compute_za(const EccKey *key,
                   const uint8_t *user_id, size_t user_id_len,
                   uint8_t za[32])
{
    const EccCurve *curve;
    const uint8_t *uid;
    size_t uid_len;
    DigestCtx ctx;
    const DigestSpec *spec;
    uint8_t entl[2];
    uint8_t buf[32];
    Bn px, py;
    uint16_t bits;
    int rc;

    if (key == NULL || key->curve == NULL || za == NULL)
        return CryptoErrParam;
    if (key->curve->algorithm != AsymmetricSM2)
        return CryptoErrAlgo;

    rc = resolve_user_id(&uid, &uid_len, user_id, user_id_len);
    if (rc != CryptoOK)
        return rc;

    za_lock();
    if (za_cache_copy(key, uid, uid_len, za)) {
        za_unlock();
        return CryptoOK;
    }
    za_unlock();

    curve = key->curve;
    bits = (uint16_t)(uid_len * 8u);
    entl[0] = (uint8_t)(bits >> 8);
    entl[1] = (uint8_t)bits;

    rc = ecc_point_to_affine(&px, &py, &key->pub, curve);
    if (rc != CryptoOK)
        return rc;

    spec = sm3_spec();
    spec->init(&ctx);
    spec->update(&ctx, entl, sizeof(entl));
    spec->update(&ctx, uid, uid_len);

    if (bn_to_bytes(&curve->a, buf, 32) != 0)
        return CryptoErrInternal;
    spec->update(&ctx, buf, 32);
    if (bn_to_bytes(&curve->b, buf, 32) != 0)
        return CryptoErrInternal;
    spec->update(&ctx, buf, 32);
    if (bn_to_bytes(&curve->gx, buf, 32) != 0)
        return CryptoErrInternal;
    spec->update(&ctx, buf, 32);
    if (bn_to_bytes(&curve->gy, buf, 32) != 0)
        return CryptoErrInternal;
    spec->update(&ctx, buf, 32);
    if (bn_to_bytes(&px, buf, 32) != 0)
        return CryptoErrInternal;
    spec->update(&ctx, buf, 32);
    if (bn_to_bytes(&py, buf, 32) != 0)
        return CryptoErrInternal;
    spec->update(&ctx, buf, 32);
    spec->final(&ctx, za);
    if (uid_len <= sizeof(key->sm2_za_id)) {
        EccKey *mut = (EccKey *)key; /* 惰性缓存，不改变公钥 */

        za_lock();
        memset(mut->sm2_za_id, 0, sizeof(mut->sm2_za_id));
        if (uid_len > 0)
            memcpy(mut->sm2_za_id, uid, uid_len);
        mut->sm2_za_id_len = (uint32_t)uid_len;
        memcpy(mut->sm2_za, za, 32);
        mut->sm2_za_ready = 1;
        za_unlock();
    }
    return CryptoOK;
}

static int sm2_digest_e(const EccKey *key,
                        const uint8_t *user_id, size_t user_id_len,
                        const uint8_t *msg, size_t msg_len, Bn *e)
{
    uint8_t za[32];
    uint8_t hash[32];
    DigestCtx ctx;
    const DigestSpec *spec;
    int rc;

    rc = sm2_compute_za(key, user_id, user_id_len, za);
    if (rc != CryptoOK)
        return rc;

    spec = sm3_spec();
    spec->init(&ctx);
    spec->update(&ctx, za, 32);
    if (msg != NULL && msg_len > 0)
        spec->update(&ctx, msg, msg_len);
    spec->final(&ctx, hash);

    if (bn_from_bytes(e, hash, 32) != 0)
        return CryptoErrInternal;
    cl_secure_zero(za, sizeof(za));
    cl_secure_zero(hash, sizeof(hash));
    return CryptoOK;
}

int sm2_sign(const EccKey *key,
             const uint8_t *user_id, size_t user_id_len,
             const uint8_t *msg, size_t msg_len,
             uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    const EccCurve *curve;
    Bn e, k, r, s, tmp, inv, rk;
    EccPoint R;
    Bn rx, ry;
    int attempt;
    int rc;

    if (key == NULL || sig == NULL || sig_len == NULL || key->curve == NULL)
        return CryptoErrParam;
    if (!key->has_private)
        return CryptoErrKey;
    if (key->curve->algorithm != AsymmetricSM2)
        return CryptoErrAlgo;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;

    curve = key->curve;
    *sig_len = 64;
    if (sig_cap < 64)
        return CryptoErrSize;

    rc = sm2_digest_e(key, user_id, user_id_len, msg, msg_len, &e);
    if (rc != CryptoOK)
        return rc;

    /* (1+d)^{-1} 与 k 无关。d ∈ [1,n-2] ⇒ 1+d ∈ [2,n-1]。 */
    if (fe256_curve_ok(curve)) {
        if (fe256_sm2_inv_1pd(&inv, key) != 0)
            return CryptoErrInternal;
    } else {
        bn_add_u32(&tmp, &key->d, 1);
        if (bn_mod_inverse(&inv, &tmp, &curve->n) != 0)
            return CryptoErrInternal;
    }

    for (attempt = 0; attempt < 128; attempt++) {
        if (bn_random_below(&k, &curve->n) != CryptoOK) {
            cl_secure_zero(&k, sizeof(k));
            cl_secure_zero(&inv, sizeof(inv));
            return CryptoErrRandom;
        }
        if (bn_is_zero(&k))
            continue;

        if (fe256_curve_ok(curve)) {
            rc = fe256_point_mul_g_xy(&rx, &ry, &k, curve);
        } else {
            rc = ecc_point_mul_g(&R, &k, curve);
            if (rc == CryptoOK &&
                ecc_point_to_affine(&rx, &ry, &R, curve) != CryptoOK)
                rc = CryptoErrInternal;
        }
        if (rc != CryptoOK) {
            cl_secure_zero(&k, sizeof(k));
            cl_secure_zero(&inv, sizeof(inv));
            return rc;
        }

        bn_add_mod(&r, &e, &rx, &curve->n);
        if (bn_is_zero(&r))
            continue;
        bn_add_mod(&tmp, &r, &k, &curve->n);
        if (bn_is_zero(&tmp))
            continue;

        if (bn_mod_mul(&rk, &r, &key->d, &curve->n) != 0) {
            cl_secure_zero(&k, sizeof(k));
            cl_secure_zero(&inv, sizeof(inv));
            return CryptoErrInternal;
        }
        bn_sub_mod(&tmp, &k, &rk, &curve->n);
        if (bn_mod_mul(&s, &inv, &tmp, &curve->n) != 0) {
            cl_secure_zero(&k, sizeof(k));
            cl_secure_zero(&inv, sizeof(inv));
            return CryptoErrInternal;
        }
        if (bn_is_zero(&s))
            continue;

        if (bn_to_bytes(&r, sig, 32) != 0 || bn_to_bytes(&s, sig + 32, 32) != 0) {
            cl_secure_zero(&k, sizeof(k));
            cl_secure_zero(&inv, sizeof(inv));
            return CryptoErrInternal;
        }

        cl_secure_zero(&k, sizeof(k));
        cl_secure_zero(&inv, sizeof(inv));
        return CryptoOK;
    }

    cl_secure_zero(&k, sizeof(k));
    cl_secure_zero(&inv, sizeof(inv));
    return CryptoErrInternal;
}

int sm2_verify(const EccKey *key,
               const uint8_t *user_id, size_t user_id_len,
               const uint8_t *msg, size_t msg_len,
               const uint8_t *sig, size_t sig_len)
{
    const EccCurve *curve;
    Bn e, r, s, t, Rcmp;
    EccPoint sum;
    Bn x1, y1;
    int rc;

    if (key == NULL || sig == NULL || key->curve == NULL)
        return CryptoErrParam;
    if (key->curve->algorithm != AsymmetricSM2)
        return CryptoErrAlgo;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;
    if (sig_len != 64)
        return CryptoErrFormat;

    curve = key->curve;
    if (bn_from_bytes(&r, sig, 32) != 0 || bn_from_bytes(&s, sig + 32, 32) != 0)
        return CryptoErrFormat;
    if (bn_is_zero(&r) || bn_cmp(&r, &curve->n) >= 0 ||
        bn_is_zero(&s) || bn_cmp(&s, &curve->n) >= 0)
        return CryptoErrAuth;

    rc = sm2_digest_e(key, user_id, user_id_len, msg, msg_len, &e);
    if (rc != CryptoOK)
        return rc;

    bn_add_mod(&t, &r, &s, &curve->n);
    if (bn_is_zero(&t))
        return CryptoErrAuth;

    if (fe256_curve_ok(curve)) {
        rc = fe256_mul2_g_key(&sum, &s, &t, key, curve);
        if (rc != CryptoOK)
            return rc;
    } else {
        EccPoint g;

        bn_copy(&g.x, &curve->gx);
        bn_copy(&g.y, &curve->gy);
        bn_set_u32(&g.z, 1);
        rc = ecc_point_mul2(&sum, &s, &g, &t, &key->pub, curve);
        if (rc != CryptoOK)
            return rc;
    }
    if (ecc_point_is_infinity(&sum))
        return CryptoErrAuth;
    if (ecc_point_to_affine(&x1, &y1, &sum, curve) != CryptoOK)
        return CryptoErrInternal;

    bn_add_mod(&Rcmp, &e, &x1, &curve->n);
    if (bn_cmp(&Rcmp, &r) != 0)
        return CryptoErrAuth;
    return CryptoOK;
}

static int encode_c1(uint8_t out[SM2_C1_LEN], const Bn *x, const Bn *y)
{
    out[0] = 0x04;
    if (bn_to_bytes(x, out + 1, 32) != 0 || bn_to_bytes(y, out + 33, 32) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}

static int decode_c1(const uint8_t *in, size_t in_len, Bn *x, Bn *y,
                     const EccCurve *curve)
{
    if (in_len < SM2_C1_LEN)
        return CryptoErrFormat;
    if (in[0] != 0x04)
        return CryptoErrFormat;
    if (bn_from_bytes(x, in + 1, 32) != 0 || bn_from_bytes(y, in + 33, 32) != 0)
        return CryptoErrFormat;
    if (!ecc_point_on_curve(x, y, curve))
        return CryptoErrFormat;
    return CryptoOK;
}

int sm2_encrypt(const EccKey *key,
                const uint8_t *in, size_t in_len,
                uint8_t *out, size_t out_cap, size_t *out_len)
{
    const EccCurve *curve;
    Bn k, x1, y1, x2, y2;
    EccPoint C1, S;
    uint8_t *t = NULL;
    uint8_t xy[64];
    uint8_t c3[32];
    DigestCtx ctx;
    const DigestSpec *spec;
    size_t need;
    int attempt;
    int rc = CryptoErrInternal;

    if (key == NULL || out == NULL || out_len == NULL || key->curve == NULL)
        return CryptoErrParam;
    if (key->curve->algorithm != AsymmetricSM2)
        return CryptoErrAlgo;
    if (in == NULL && in_len > 0)
        return CryptoErrParam;

    curve = key->curve;
    need = SM2_C1_LEN + SM2_C3_LEN + in_len;
    *out_len = need;
    if (out_cap < need)
        return CryptoErrSize;

    if (in_len > 0) {
        t = (uint8_t *)malloc(in_len);
        if (t == NULL)
            return CryptoErrInternal;
    }

    for (attempt = 0; attempt < 128; attempt++) {
        if (bn_random_below(&k, &curve->n) != CryptoOK) {
            rc = CryptoErrRandom;
            goto fail;
        }
        if (bn_is_zero(&k))
            continue;

        rc = ecc_point_mul_g(&C1, &k, curve);
        if (rc != CryptoOK)
            goto fail;
        if (ecc_point_to_affine(&x1, &y1, &C1, curve) != CryptoOK) {
            rc = CryptoErrInternal;
            goto fail;
        }

        rc = ecc_point_mul(&S, &k, &key->pub, curve);
        if (rc != CryptoOK)
            goto fail;
        if (ecc_point_is_infinity(&S))
            continue;
        if (ecc_point_to_affine(&x2, &y2, &S, curve) != CryptoOK) {
            rc = CryptoErrInternal;
            goto fail;
        }

        if (bn_to_bytes(&x2, xy, 32) != 0 || bn_to_bytes(&y2, xy + 32, 32) != 0) {
            rc = CryptoErrInternal;
            goto fail;
        }

        if (in_len > 0) {
            rc = kdf_sm3(xy, 64, t, in_len);
            if (rc != CryptoOK)
                goto fail;
            if (kdf_is_all_zero(t, in_len))
                continue;
        }

        rc = encode_c1(out, &x1, &y1);
        if (rc != CryptoOK)
            goto fail;

        spec = sm3_spec();
        spec->init(&ctx);
        spec->update(&ctx, xy, 32);
        if (in != NULL && in_len > 0)
            spec->update(&ctx, in, in_len);
        spec->update(&ctx, xy + 32, 32);
        spec->final(&ctx, c3);
        memcpy(out + SM2_C1_LEN, c3, SM2_C3_LEN);

        if (in_len > 0) {
            size_t i;

            for (i = 0; i < in_len; i++)
                out[SM2_C1_LEN + SM2_C3_LEN + i] = in[i] ^ t[i];
        }

        cl_secure_zero(&k, sizeof(k));
        cl_secure_zero(xy, sizeof(xy));
        if (t != NULL) {
            cl_secure_zero(t, in_len);
            free(t);
        }
        return CryptoOK;
    }

    rc = CryptoErrInternal;
fail:
    cl_secure_zero(&k, sizeof(k));
    cl_secure_zero(xy, sizeof(xy));
    if (t != NULL) {
        cl_secure_zero(t, in_len);
        free(t);
    }
    return rc;
}

static int sm2_decrypt_layout(const EccKey *key, const uint8_t *in, size_t in_len,
                              int c1c3c2, uint8_t *out, size_t out_cap,
                              size_t *out_len)
{
    const EccCurve *curve = key->curve;
    Bn x1, y1, x2, y2;
    EccPoint C1, S;
    const uint8_t *c2;
    const uint8_t *c3;
    size_t msg_len;
    uint8_t *t = NULL;
    uint8_t xy[64];
    uint8_t c3_chk[32];
    DigestCtx ctx;
    const DigestSpec *spec;
    size_t i;
    int rc;

    msg_len = in_len - SM2_C1_LEN - SM2_C3_LEN;
    if (out_cap < msg_len)
        return CryptoErrSize;

    rc = decode_c1(in, in_len, &x1, &y1, curve);
    if (rc != CryptoOK)
        return rc;
    rc = ecc_point_from_affine(&C1, &x1, &y1, curve);
    if (rc != CryptoOK)
        return rc;

    rc = ecc_point_mul(&S, &key->d, &C1, curve);
    if (rc != CryptoOK)
        return rc;
    if (ecc_point_is_infinity(&S))
        return CryptoErrAuth;
    if (ecc_point_to_affine(&x2, &y2, &S, curve) != CryptoOK)
        return CryptoErrInternal;
    if (bn_to_bytes(&x2, xy, 32) != 0 || bn_to_bytes(&y2, xy + 32, 32) != 0)
        return CryptoErrInternal;

    if (c1c3c2) {
        c3 = in + SM2_C1_LEN;
        c2 = in + SM2_C1_LEN + SM2_C3_LEN;
    } else {
        c2 = in + SM2_C1_LEN;
        c3 = in + SM2_C1_LEN + msg_len;
    }

    if (msg_len > 0) {
        t = (uint8_t *)malloc(msg_len);
        if (t == NULL)
            return CryptoErrInternal;
        rc = kdf_sm3(xy, 64, t, msg_len);
        if (rc != CryptoOK) {
            free(t);
            return rc;
        }
        if (kdf_is_all_zero(t, msg_len)) {
            cl_secure_zero(t, msg_len);
            free(t);
            return CryptoErrAuth;
        }
        for (i = 0; i < msg_len; i++)
            out[i] = c2[i] ^ t[i];
        cl_secure_zero(t, msg_len);
        free(t);
    }

    spec = sm3_spec();
    spec->init(&ctx);
    spec->update(&ctx, xy, 32);
    if (msg_len > 0)
        spec->update(&ctx, out, msg_len);
    spec->update(&ctx, xy + 32, 32);
    spec->final(&ctx, c3_chk);

    if (cl_ct_memcmp(c3_chk, c3, SM2_C3_LEN) != 0) {
        if (msg_len > 0)
            cl_secure_zero(out, msg_len);
        return CryptoErrAuth;
    }

    *out_len = msg_len;
    cl_secure_zero(xy, sizeof(xy));
    return CryptoOK;
}

int sm2_decrypt(const EccKey *key,
                const uint8_t *in, size_t in_len,
                uint8_t *out, size_t out_cap, size_t *out_len)
{
    int rc;

    if (key == NULL || in == NULL || out == NULL || out_len == NULL ||
        key->curve == NULL)
        return CryptoErrParam;
    if (!key->has_private)
        return CryptoErrKey;
    if (key->curve->algorithm != AsymmetricSM2)
        return CryptoErrAlgo;
    if (in_len < SM2_C1_LEN + SM2_C3_LEN)
        return CryptoErrFormat;

    /* 优先 C1C3C2（默认 / OpenSSL 常用），失败再试 C1C2C3 */
    rc = sm2_decrypt_layout(key, in, in_len, 1, out, out_cap, out_len);
    if (rc == CryptoOK)
        return CryptoOK;
    return sm2_decrypt_layout(key, in, in_len, 0, out, out_cap, out_len);
}

/* x̄ = 2^127 + (x & (2^127 - 1))，适用于 sm2p256v1 */
static int sm2_xbar(Bn *xbar, const Bn *x)
{
    uint8_t xb[32];

    if (bn_to_bytes(x, xb, 32) != 0)
        return -1;
    memset(xb, 0, 16);
    xb[16] = (uint8_t)((xb[16] & 0x7fu) | 0x80u);
    if (bn_from_bytes(xbar, xb, 32) != 0)
        return -1;
    return 0;
}

static int sm2_confirm_tag(uint8_t prefix,
                           const uint8_t xy[64],
                           const uint8_t za[32], const uint8_t zb[32],
                           const uint8_t ra[64], const uint8_t rb[64],
                           uint8_t out[32])
{
    DigestCtx ctx;
    const DigestSpec *spec = sm3_spec();
    uint8_t inner[32];

    spec->init(&ctx);
    spec->update(&ctx, xy, 32);
    spec->update(&ctx, za, 32);
    spec->update(&ctx, zb, 32);
    spec->update(&ctx, ra, 64);
    spec->update(&ctx, rb, 64);
    spec->final(&ctx, inner);

    spec->init(&ctx);
    spec->update(&ctx, &prefix, 1);
    spec->update(&ctx, xy + 32, 32);
    spec->update(&ctx, inner, 32);
    spec->final(&ctx, out);
    cl_secure_zero(inner, sizeof(inner));
    return CryptoOK;
}

static int sm2_check_ecc_key(const EccKey *key, int need_private)
{
    Bn ax, ay;

    if (key == NULL || key->curve == NULL)
        return CryptoErrParam;
    if (key->curve->algorithm != AsymmetricSM2)
        return CryptoErrAlgo;
    if (need_private && !key->has_private)
        return CryptoErrKey;
    if (ecc_point_is_infinity(&key->pub))
        return CryptoErrKey;
    if (key->pub_valid)
        return CryptoOK;
    if (ecc_point_to_affine(&ax, &ay, &key->pub, key->curve) != CryptoOK)
        return CryptoErrKey;
    if (!ecc_point_on_curve(&ax, &ay, key->curve))
        return CryptoErrKey;
    ((EccKey *)key)->pub_valid = 1;
    return CryptoOK;
}

int sm2_exchange(Sm2ExchangeRole role,
                 const EccKey *self_static, const EccKey *self_ephemeral,
                 const EccKey *peer_static, const EccKey *peer_ephemeral,
                 const uint8_t *self_id, size_t self_id_len,
                 const uint8_t *peer_id, size_t peer_id_len,
                 uint8_t *out_key, size_t key_len,
                 uint8_t *confirm_out,
                 const uint8_t *peer_confirm, size_t peer_confirm_len)
{
    const EccCurve *curve;
    const EccKey *key_a_static;
    const EccKey *key_b_static;
    const EccKey *ra_key;
    const EccKey *rb_key;
    const uint8_t *id_a;
    const uint8_t *id_b;
    size_t id_a_len, id_b_len;
    uint8_t za[32], zb[32];
    uint8_t ra_xy[64], rb_xy[64], u_xy[64];
    uint8_t kdf_in[128];
    uint8_t expect[32];
    Bn x1, y1, x2, y2, xu, yu;
    Bn xbar_self, xbar_peer, t, tmp;
    EccPoint peer_scaled, sum, shared;
    int rc;

    if (out_key == NULL || key_len == 0)
        return CryptoErrParam;
    if (role != Sm2ExchangeInitiator && role != Sm2ExchangeResponder)
        return CryptoErrParam;
    if (peer_confirm != NULL && peer_confirm_len != 32)
        return CryptoErrParam;

    rc = sm2_check_ecc_key(self_static, 1);
    if (rc != CryptoOK)
        return rc;
    rc = sm2_check_ecc_key(self_ephemeral, 1);
    if (rc != CryptoOK)
        return rc;
    rc = sm2_check_ecc_key(peer_static, 0);
    if (rc != CryptoOK)
        return rc;
    rc = sm2_check_ecc_key(peer_ephemeral, 0);
    if (rc != CryptoOK)
        return rc;

    curve = self_static->curve;
    if (self_ephemeral->curve != curve || peer_static->curve != curve ||
        peer_ephemeral->curve != curve)
        return CryptoErrKey;

    if (role == Sm2ExchangeInitiator) {
        key_a_static = self_static;
        key_b_static = peer_static;
        ra_key = self_ephemeral;
        rb_key = peer_ephemeral;
        id_a = self_id;
        id_a_len = self_id_len;
        id_b = peer_id;
        id_b_len = peer_id_len;
    } else {
        key_a_static = peer_static;
        key_b_static = self_static;
        ra_key = peer_ephemeral;
        rb_key = self_ephemeral;
        id_a = peer_id;
        id_a_len = peer_id_len;
        id_b = self_id;
        id_b_len = self_id_len;
    }

    rc = sm2_compute_za(key_a_static, id_a, id_a_len, za);
    if (rc != CryptoOK)
        return rc;
    rc = sm2_compute_za(key_b_static, id_b, id_b_len, zb);
    if (rc != CryptoOK)
        return rc;

    if (ecc_point_to_affine(&x1, &y1, &ra_key->pub, curve) != CryptoOK ||
        ecc_point_to_affine(&x2, &y2, &rb_key->pub, curve) != CryptoOK)
        return CryptoErrInternal;
    if (bn_to_bytes(&x1, ra_xy, 32) != 0 || bn_to_bytes(&y1, ra_xy + 32, 32) != 0 ||
        bn_to_bytes(&x2, rb_xy, 32) != 0 || bn_to_bytes(&y2, rb_xy + 32, 32) != 0)
        return CryptoErrInternal;

    /* t = (d + x̄_self * r) mod n；共享点 = [t]P_peer + [t·x̄_peer]R_peer。
     * 标量乘在 order_mont 上完成。长期公钥复用 comb，临时点首次走奇数窗。 */
    if (role == Sm2ExchangeInitiator) {
        if (sm2_xbar(&xbar_self, &x1) != 0 || sm2_xbar(&xbar_peer, &x2) != 0)
            return CryptoErrInternal;
    } else {
        if (sm2_xbar(&xbar_self, &x2) != 0 || sm2_xbar(&xbar_peer, &x1) != 0)
            return CryptoErrInternal;
    }

    if (fe256_curve_ok(curve)) {
        Bn t2;

        if (fe256_sm2_kap_scalars(&t, &t2, &self_static->d, &self_ephemeral->d,
                                  &xbar_self, &xbar_peer, curve) != 0)
            return CryptoErrInternal;
        rc = fe256_kap_shared(&shared, &t, &t2,
                              peer_static, peer_ephemeral, curve);
        cl_secure_zero(&t2, sizeof(t2));
        if (rc != CryptoOK)
            return rc;
    } else {
        if (order_mul(&tmp, &xbar_self, &self_ephemeral->d, curve) != 0)
            return CryptoErrInternal;
        bn_add_mod(&t, &self_static->d, &tmp, &curve->n);
        if (ecc_point_mul(&peer_scaled, &xbar_peer, &peer_ephemeral->pub,
                          curve) != CryptoOK ||
            ecc_point_add(&sum, &peer_static->pub, &peer_scaled, curve) !=
                CryptoOK ||
            ecc_point_mul(&shared, &t, &sum, curve) != CryptoOK)
            return CryptoErrInternal;
    }

    if (ecc_point_is_infinity(&shared))
        return CryptoErrKey;
    if (ecc_point_to_affine(&xu, &yu, &shared, curve) != CryptoOK)
        return CryptoErrInternal;
    if (bn_to_bytes(&xu, u_xy, 32) != 0 || bn_to_bytes(&yu, u_xy + 32, 32) != 0)
        return CryptoErrInternal;

    memcpy(kdf_in, u_xy, 64);
    memcpy(kdf_in + 64, za, 32);
    memcpy(kdf_in + 96, zb, 32);
    rc = kdf_sm3(kdf_in, sizeof(kdf_in), out_key, key_len);
    if (rc != CryptoOK)
        goto done;
    if (kdf_is_all_zero(out_key, key_len)) {
        rc = CryptoErrInternal;
        goto done;
    }

    if (confirm_out != NULL) {
        uint8_t prefix = (role == Sm2ExchangeInitiator) ? 0x03u : 0x02u;

        sm2_confirm_tag(prefix, u_xy, za, zb, ra_xy, rb_xy, confirm_out);
    }

    if (peer_confirm != NULL) {
        uint8_t prefix = (role == Sm2ExchangeInitiator) ? 0x02u : 0x03u;

        sm2_confirm_tag(prefix, u_xy, za, zb, ra_xy, rb_xy, expect);
        if (cl_ct_memcmp(expect, peer_confirm, 32) != 0) {
            cl_secure_zero(out_key, key_len);
            if (confirm_out != NULL)
                cl_secure_zero(confirm_out, 32);
            rc = CryptoErrAuth;
            goto done;
        }
    }

    rc = CryptoOK;

done:
    cl_secure_zero(za, sizeof(za));
    cl_secure_zero(zb, sizeof(zb));
    cl_secure_zero(u_xy, sizeof(u_xy));
    cl_secure_zero(kdf_in, sizeof(kdf_in));
    cl_secure_zero(expect, sizeof(expect));
    cl_secure_zero(&t, sizeof(t));
    cl_secure_zero(&tmp, sizeof(tmp));
    cl_secure_zero(&xbar_self, sizeof(xbar_self));
    cl_secure_zero(&xbar_peer, sizeof(xbar_peer));
    return rc;
}
