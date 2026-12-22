#include "rsa/rsa.h"

#include "common/ct.h"
#include "common/mem.h"

#include <string.h>

static int load_bn(Bn *out, const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return CryptoErrParam;
    if (len > CRYPTO_RSA_MAX_BYTES)
        return CryptoErrSize;
    if (bn_from_bytes(out, buf, len) != 0)
        return CryptoErrFormat;
    return CryptoOK;
}

static int store_bn(const Bn *v, uint8_t *buf, size_t *len_out)
{
    size_t need = bn_byte_len(v);

    if (need == 0)
        need = 1;
    if (need > CRYPTO_RSA_MAX_BYTES)
        return CryptoErrSize;
    if (bn_to_bytes(v, buf, need) != 0)
        return CryptoErrInternal;
    *len_out = need;
    return CryptoOK;
}

int rsa_import_blob(const CryptoRsaKeyBlob *blob, RsaKey *key)
{
    int rc;

    if (blob == NULL || key == NULL)
        return CryptoErrParam;

    memset(key, 0, sizeof(*key));

    rc = load_bn(&key->n, blob->n, blob->n_len);
    if (rc != CryptoOK)
        return rc;
    rc = load_bn(&key->e, blob->e, blob->e_len);
    if (rc != CryptoOK)
        return rc;

    key->bits = (uint32_t)bn_bitlen(&key->n);
    if (key->bits < 512)
        return CryptoErrKey;

    /* e 必须是不小于 3 的奇数 */
    if ((key->e.limb[0] & 1u) == 0 || bn_bitlen(&key->e) < 2 ||
        bn_cmp(&key->e, &key->n) >= 0)
        return CryptoErrKey;

    if (!blob->has_private) {
        key->has_private = 0;
        return rsa_prepare_mont(key);
    }

    rc = load_bn(&key->d, blob->d, blob->d_len);
    if (rc != CryptoOK)
        return rc;

    key->has_private = 1;
    CL_CT_SECRET(key->d.limb, sizeof(key->d.limb));

    if (blob->p_len > 0 && blob->q_len > 0) {
        rc = load_bn(&key->p, blob->p, blob->p_len);
        if (rc != CryptoOK)
            return rc;
        rc = load_bn(&key->q, blob->q, blob->q_len);
        if (rc != CryptoOK)
            return rc;
        CL_CT_SECRET(key->p.limb, sizeof(key->p.limb));
        CL_CT_SECRET(key->q.limb, sizeof(key->q.limb));

        {
            Bn pq;
            int bad = bn_mul(&pq, &key->p, &key->q) != 0 ||
                      !bn_ct_eq(&pq, &key->n);

            if (bad)
                return CryptoErrKey;
        }

        if (blob->dp_len > 0 && blob->dq_len > 0 && blob->qinv_len > 0) {
            rc = load_bn(&key->dp, blob->dp, blob->dp_len);
            if (rc != CryptoOK)
                return rc;
            rc = load_bn(&key->dq, blob->dq, blob->dq_len);
            if (rc != CryptoOK)
                return rc;
            rc = load_bn(&key->qinv, blob->qinv, blob->qinv_len);
            if (rc != CryptoOK)
                return rc;
            CL_CT_SECRET(key->dp.limb, sizeof(key->dp.limb));
            CL_CT_SECRET(key->dq.limb, sizeof(key->dq.limb));
            CL_CT_SECRET(key->qinv.limb, sizeof(key->qinv.limb));
            return rsa_prepare_mont(key);
        }
        return rsa_fill_crt(key); /* fill_crt 内会 prepare_mont */
    }

    return rsa_prepare_mont(key);
}

int rsa_export_blob(const RsaKey *key, int is_private, CryptoRsaKeyBlob *blob)
{
    int rc;

    if (key == NULL || blob == NULL)
        return CryptoErrParam;
    if (is_private && !key->has_private)
        return CryptoErrKey;

    memset(blob, 0, sizeof(*blob));

    rc = store_bn(&key->n, blob->n, &blob->n_len);
    if (rc != CryptoOK)
        return rc;
    rc = store_bn(&key->e, blob->e, &blob->e_len);
    if (rc != CryptoOK)
        return rc;

    if (!is_private) {
        blob->has_private = 0;
        return CryptoOK;
    }

    blob->has_private = 1;
    rc = store_bn(&key->d, blob->d, &blob->d_len);
    if (rc != CryptoOK)
        return rc;
    rc = store_bn(&key->p, blob->p, &blob->p_len);
    if (rc != CryptoOK)
        return rc;
    rc = store_bn(&key->q, blob->q, &blob->q_len);
    if (rc != CryptoOK)
        return rc;
    rc = store_bn(&key->dp, blob->dp, &blob->dp_len);
    if (rc != CryptoOK)
        return rc;
    rc = store_bn(&key->dq, blob->dq, &blob->dq_len);
    if (rc != CryptoOK)
        return rc;
    return store_bn(&key->qinv, blob->qinv, &blob->qinv_len);
}
