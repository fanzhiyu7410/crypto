#include "ecc/ecc.h"
#include "ecc/fe256.h"
#include "ecc/fe384.h"
#include "ecc/fe521.h"

#include "common/common.h"
#include "common/ct.h"
#include "common/mem.h"
#include "common/random.h"

#include <string.h>

static int store_bn_fixed(const Bn *v, uint8_t *buf, size_t len, size_t *out_len)
{
    if (bn_to_bytes(v, buf, len) != 0)
        return CryptoErrInternal;
    *out_len = len;
    return CryptoOK;
}

static int load_bn(Bn *out, const uint8_t *buf, size_t len, size_t max_len)
{
    if (buf == NULL || len == 0 || len > max_len)
        return CryptoErrParam;
    if (bn_from_bytes(out, buf, len) != 0)
        return CryptoErrFormat;
    return CryptoOK;
}

void ecc_key_clear(EccKey *key)
{
    if (key != NULL) {
        if (fe521_curve_ok(key->curve))
            fe521_key_clear(key);
        else if (fe384_curve_ok(key->curve))
            fe384_key_clear(key);
        else
            fe256_key_clear(key);
        cl_secure_zero(key, sizeof(*key));
    }
}

int ecc_generate(EccKey *key, AsymmetricAlgorithm algorithm)
{
    const EccCurve *curve = ecc_curve_by_algorithm(algorithm);
    Bn d;
    int attempt;
    int rc = CryptoErrInternal;

    if (key == NULL)
        return CryptoErrParam;
    if (curve == NULL)
        return CryptoErrAlgo;

    /* 只清元数据与私钥槽；pub 由 mul_g 覆写，避免扫 2.7KB 全结构。 */
    key->curve = curve;
    key->has_private = 0;
    key->pub_valid = 0;
    key->fe_comb = NULL;
    key->fe_ct_tab = NULL;
    key->sm2_inv_ready = 0;
    key->sm2_za_ready = 0;
    key->sm2_za_id_len = 0;
    key->fe_var_seen = 0;
    bn_init(&key->d);

    for (attempt = 0; attempt < 128; attempt++) {
        Bn n_minus_1;

        if (bn_random_below(&d, &curve->n) != CryptoOK)
            return CryptoErrRandom;
        if (bn_is_zero(&d))
            continue;
        /* SM2 要求 d ∈ [1, n-2] */
        if (algorithm == AsymmetricSM2) {
            if (bn_sub_u32(&n_minus_1, &curve->n, 1) != 0)
                return CryptoErrInternal;
            if (!bn_ct_lt(&d, &n_minus_1))
                continue;
        }
        CL_CT_SECRET(d.limb, sizeof(d.limb));

        if (fe256_curve_ok(curve)) {
            Bn x, y;

            rc = fe256_point_mul_g_xy(&x, &y, &d, curve);
            if (rc != CryptoOK)
                goto fail;
            bn_copy(&key->pub.x, &x);
            bn_copy(&key->pub.y, &y);
            bn_set_u32(&key->pub.z, 1);
        } else {
            rc = ecc_point_mul_g(&key->pub, &d, curve);
            if (rc != CryptoOK)
                goto fail;
            if (ecc_point_is_infinity(&key->pub))
                continue;
        }

        bn_copy(&key->d, &d);
        key->has_private = 1;
        key->pub_valid = 1;
        CL_CT_PUBLIC(&key->pub, sizeof(key->pub));
        cl_secure_zero(&d, sizeof(d));
        return CryptoOK;
    }

fail:
    cl_secure_zero(&d, sizeof(d));
    ecc_key_clear(key);
    return rc;
}

int ecc_import_blob(const CryptoEccKeyBlob *blob, EccKey *key)
{
    const EccCurve *curve;
    Bn qx, qy;
    int rc;

    if (blob == NULL || key == NULL)
        return CryptoErrParam;

    curve = ecc_curve_by_algorithm(blob->algorithm);
    if (curve == NULL)
        return CryptoErrAlgo;

    memset(key, 0, sizeof(*key));
    key->curve = curve;

    rc = load_bn(&qx, blob->qx, blob->qx_len, curve->field_len);
    if (rc != CryptoOK)
        return rc;
    rc = load_bn(&qy, blob->qy, blob->qy_len, curve->field_len);
    if (rc != CryptoOK)
        return rc;

    rc = ecc_point_from_affine(&key->pub, &qx, &qy, curve);
    if (rc != CryptoOK)
        return rc;
    /* from_affine 已做点在曲线上校验 */
    key->pub_valid = 1;

    if (!blob->has_private) {
        key->has_private = 0;
        return CryptoOK;
    }

    rc = load_bn(&key->d, blob->d, blob->d_len, curve->field_len);
    if (rc != CryptoOK)
        return rc;
    if (bn_is_zero(&key->d) || !bn_ct_lt(&key->d, &curve->n))
        return CryptoErrKey;
    if (blob->algorithm == AsymmetricSM2) {
        /* SM2 要求 d ∈ [1, n-2]：d = n-1 时 (1+d) 不可逆，无法签名 */
        Bn n_minus_1;

        if (bn_sub_u32(&n_minus_1, &curve->n, 1) != 0)
            return CryptoErrInternal;
        if (!bn_ct_lt(&key->d, &n_minus_1))
            return CryptoErrKey;
    }

    CL_CT_SECRET(key->d.limb, sizeof(key->d.limb));
    {
        EccPoint check;
        Bn ax, ay, bx, by;

        rc = ecc_point_mul_g(&check, &key->d, curve);
        if (rc != CryptoOK)
            return rc;
        CL_CT_PUBLIC(&check, sizeof(check));
        if (ecc_point_to_affine(&ax, &ay, &check, curve) != CryptoOK ||
            ecc_point_to_affine(&bx, &by, &key->pub, curve) != CryptoOK)
            return CryptoErrInternal;
        if (bn_cmp(&ax, &bx) != 0 || bn_cmp(&ay, &by) != 0)
            return CryptoErrKey;
    }

    key->has_private = 1;
    return CryptoOK;
}

int ecc_export_blob(const EccKey *key, int is_private, CryptoEccKeyBlob *blob)
{
    Bn x, y;
    int rc;

    if (key == NULL || blob == NULL || key->curve == NULL)
        return CryptoErrParam;
    if (is_private && !key->has_private)
        return CryptoErrKey;

    memset(blob, 0, sizeof(*blob));
    blob->algorithm = key->curve->algorithm;

    rc = ecc_point_to_affine(&x, &y, &key->pub, key->curve);
    if (rc != CryptoOK)
        return rc;
    rc = store_bn_fixed(&x, blob->qx, key->curve->field_len, &blob->qx_len);
    if (rc != CryptoOK)
        return rc;
    rc = store_bn_fixed(&y, blob->qy, key->curve->field_len, &blob->qy_len);
    if (rc != CryptoOK)
        return rc;

    if (!is_private) {
        blob->has_private = 0;
        return CryptoOK;
    }

    blob->has_private = 1;
    return store_bn_fixed(&key->d, blob->d, key->curve->field_len, &blob->d_len);
}
