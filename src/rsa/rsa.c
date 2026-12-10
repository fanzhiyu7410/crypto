#include "rsa/rsa.h"

#include "common/common.h"
#include "common/mem.h"

#include <string.h>

#define RSA_E 65537u

size_t rsa_modulus_bytes(const RsaKey *key)
{
    int bits = bn_bitlen(&key->n);

    if (bits <= 0)
        return 0;
    return (size_t)((bits + 7) / 8);
}

void rsa_key_clear(RsaKey *key)
{
    if (key != NULL)
        cl_secure_zero(key, sizeof(*key));
}

int rsa_prepare_mont(RsaKey *key)
{
    int rc;

    if (key == NULL)
        return CryptoErrParam;
    if (bn_is_zero(&key->n))
        return CryptoErrKey;

    rc = mont_init(&key->mont_n, &key->n);
    if (rc != CryptoOK) {
        key->mont_n_ready = 0;
        return rc;
    }
    key->mont_n_ready = 1;

    key->mont_pq_ready = 0;
    if (!bn_is_zero(&key->p) && !bn_is_zero(&key->q)) {
        if (mont_init(&key->mont_p, &key->p) != CryptoOK ||
            mont_init(&key->mont_q, &key->q) != CryptoOK) {
            cl_secure_zero(&key->mont_p, sizeof(key->mont_p));
            cl_secure_zero(&key->mont_q, sizeof(key->mont_q));
            return CryptoErrInternal;
        }
        key->mont_pq_ready = 1;
    }
    return CryptoOK;
}

int rsa_fill_crt(RsaKey *key)
{
    Bn pm1, qm1, qr;
    int rc;

    if (key == NULL || !key->has_private)
        return CryptoErrKey;

    bn_copy(&pm1, &key->p);
    if (bn_sub_u32(&pm1, &pm1, 1) != 0)
        return CryptoErrKey;
    bn_copy(&qm1, &key->q);
    if (bn_sub_u32(&qm1, &qm1, 1) != 0)
        return CryptoErrKey;

    if (bn_mod(&key->dp, &key->d, &pm1) != 0)
        return CryptoErrInternal;
    if (bn_mod(&key->dq, &key->d, &qm1) != 0)
        return CryptoErrInternal;

    if (bn_mod(&qr, &key->q, &key->p) != 0)
        return CryptoErrInternal;
    if (bn_mod_inverse(&key->qinv, &qr, &key->p) != 0)
        rc = CryptoErrKey;
    else
        rc = CryptoOK;

    cl_secure_zero(&pm1, sizeof(pm1));
    cl_secure_zero(&qm1, sizeof(qm1));
    cl_secure_zero(&qr, sizeof(qr));
    if (rc == CryptoOK)
        rc = rsa_prepare_mont(key);
    return rc;
}

int rsa_generate(RsaKey *key, uint32_t bits)
{
    RsaKey tmp;
    Bn pm1, qm1, phi, num;
    uint32_t r, k;
    int found = 0;
    int attempt;
    int rc = CryptoErrInternal;

    if (key == NULL)
        return CryptoErrParam;
    if (bits < 512 || bits > (uint32_t)(BN_BITS - 8) || (bits % 8) != 0)
        return CryptoErrParam;
    /* 素数长度为偶数位, 且模数至少保留 2 位余量 */
    if ((bits % 16) != 0)
        return CryptoErrParam;

    memset(&tmp, 0, sizeof(tmp));
    bn_set_u32(&tmp.e, RSA_E);

    for (attempt = 0; attempt < 128; attempt++) {
        rc = bn_random_prime(&tmp.p, (int)(bits / 2), 16);
        if (rc != CryptoOK)
            goto fail;
        rc = bn_random_prime(&tmp.q, (int)(bits / 2), 16);
        if (rc != CryptoOK)
            goto fail;

        if (bn_cmp(&tmp.p, &tmp.q) == 0)
            continue;
        if (bn_cmp(&tmp.p, &tmp.q) < 0) {
            Bn swap = tmp.p;
            tmp.p = tmp.q;
            tmp.q = swap;
        }

        bn_copy(&pm1, &tmp.p);
        if (bn_sub_u32(&pm1, &pm1, 1) != 0)
            continue;
        bn_copy(&qm1, &tmp.q);
        if (bn_sub_u32(&qm1, &qm1, 1) != 0)
            continue;

        if (bn_mod_u32(&pm1, RSA_E) == 0 || bn_mod_u32(&qm1, RSA_E) == 0)
            continue;

        if (bn_mul(&tmp.n, &tmp.p, &tmp.q) != 0)
            continue;
        if (bn_bitlen(&tmp.n) != (int)bits)
            continue;

        found = 1;
        break;
    }
    if (!found) {
        rc = CryptoErrInternal;
        goto fail;
    }

    if (bn_mul(&phi, &pm1, &qm1) != 0) {
        rc = CryptoErrInternal;
        goto fail;
    }

    /* d = e^{-1} mod phi, 用 e 很小的事实反解 (k*phi + 1) / e */
    r = bn_mod_u32(&phi, RSA_E);
    found = 0;
    for (k = 1; k < RSA_E; k++) {
        if (((uint64_t)k * r + 1) % RSA_E == 0) {
            found = 1;
            break;
        }
    }
    if (!found) {
        rc = CryptoErrInternal;
        goto fail;
    }
    if (bn_mul_u32(&num, &phi, k) != 0) {
        rc = CryptoErrInternal;
        goto fail;
    }
    bn_add_u32(&num, &num, 1);
    bn_div_u32(&tmp.d, NULL, &num, RSA_E);

    tmp.bits = bits;
    tmp.has_private = 1;

    rc = rsa_fill_crt(&tmp);
    if (rc != CryptoOK)
        goto fail;

    *key = tmp;
    /* mont 已在 fill_crt→prepare_mont 中建好；清零临时副本避免泄漏 */
    cl_secure_zero(&tmp, sizeof(tmp));
    cl_secure_zero(&pm1, sizeof(pm1));
    cl_secure_zero(&qm1, sizeof(qm1));
    cl_secure_zero(&phi, sizeof(phi));
    cl_secure_zero(&num, sizeof(num));
    return CryptoOK;

fail:
    cl_secure_zero(&tmp, sizeof(tmp));
    cl_secure_zero(&pm1, sizeof(pm1));
    cl_secure_zero(&qm1, sizeof(qm1));
    cl_secure_zero(&phi, sizeof(phi));
    cl_secure_zero(&num, sizeof(num));
    return rc;
}

static int check_input(const RsaKey *key, const uint8_t *in, size_t in_len,
                       uint8_t *out, size_t out_cap, size_t *out_len,
                       size_t *k_out, Bn *m)
{
    size_t k = rsa_modulus_bytes(key);

    if (k == 0)
        return CryptoErrKey;
    if (in == NULL && in_len > 0)
        return CryptoErrParam;
    if (out == NULL || out_len == NULL)
        return CryptoErrParam;
    if (out_cap < k) {
        *out_len = k;
        return CryptoErrSize;
    }
    if (in_len > k)
        return CryptoErrSize;

    bn_init(m);
    if (bn_from_bytes(m, in, in_len) != 0)
        return CryptoErrSize;
    if (bn_cmp(m, &key->n) >= 0)
        return CryptoErrKey;

    *k_out = k;
    return CryptoOK;
}

static int rsa_ensure_mont_n(const RsaKey *key)
{
    if (key->mont_n_ready)
        return CryptoOK;
    /* 兼容未走 prepare 的旧路径：懒初始化（去掉 const 仅写缓存） */
    return rsa_prepare_mont((RsaKey *)key);
}

static int rsa_raw_exponent(const RsaKey *key, const Bn *exp,
                            const uint8_t *in, size_t in_len,
                            uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t k = 0;
    Bn m, c;
    int rc;

    rc = check_input(key, in, in_len, out, out_cap, out_len, &k, &m);
    if (rc != CryptoOK)
        return rc;

    rc = rsa_ensure_mont_n(key);
    if (rc != CryptoOK)
        goto done;

    /* 公钥 e=65537 走专用快路 */
    if (exp == &key->e && key->e.n == 1 && key->e.limb[0] == RSA_E)
        rc = bn_mod_exp_u32_mont(&c, &m, RSA_E, &key->mont_n);
    else
        rc = bn_mod_exp_mont(&c, &m, exp, &key->mont_n);
    if (rc != CryptoOK)
        goto done;
    if (bn_to_bytes(&c, out, k) != 0)
        rc = CryptoErrInternal;
    else {
        *out_len = k;
        rc = CryptoOK;
    }

done:
    cl_secure_zero(&m, sizeof(m));
    cl_secure_zero(&c, sizeof(c));
    return rc;
}

static int rsa_raw_crt(const RsaKey *key, const uint8_t *in, size_t in_len,
                       uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t k = 0;
    Bn m, cp, cq, m1, m2, h, hn, t, res;
    int rc;

    rc = check_input(key, in, in_len, out, out_cap, out_len, &k, &m);
    if (rc != CryptoOK)
        return rc;

    if (!key->mont_pq_ready) {
        rc = rsa_prepare_mont((RsaKey *)key);
        if (rc != CryptoOK || !key->mont_pq_ready) {
            rc = CryptoErrInternal;
            goto done;
        }
    }

    if (bn_mod(&cp, &m, &key->p) != 0 ||
        bn_mod(&cq, &m, &key->q) != 0) {
        rc = CryptoErrInternal;
        goto done;
    }

    rc = bn_mod_exp_mont(&m1, &cp, &key->dp, &key->mont_p);
    if (rc != CryptoOK)
        goto done;
    rc = bn_mod_exp_mont(&m2, &cq, &key->dq, &key->mont_q);
    if (rc != CryptoOK)
        goto done;

    /* h = qinv * (m1 - m2) mod p; m = m2 + h*q */
    bn_sub_mod(&t, &m1, &m2, &key->p);
    if (bn_mul(&hn, &key->qinv, &t) != 0 ||
        bn_mod(&h, &hn, &key->p) != 0) {
        rc = CryptoErrInternal;
        goto done;
    }
    if (bn_mul(&t, &h, &key->q) != 0) {
        rc = CryptoErrInternal;
        goto done;
    }
    bn_add(&res, &m2, &t);

    if (bn_to_bytes(&res, out, k) != 0)
        rc = CryptoErrInternal;
    else {
        *out_len = k;
        rc = CryptoOK;
    }

done:
    cl_secure_zero(&m, sizeof(m));
    cl_secure_zero(&cp, sizeof(cp));
    cl_secure_zero(&cq, sizeof(cq));
    cl_secure_zero(&m1, sizeof(m1));
    cl_secure_zero(&m2, sizeof(m2));
    cl_secure_zero(&h, sizeof(h));
    cl_secure_zero(&hn, sizeof(hn));
    cl_secure_zero(&t, sizeof(t));
    cl_secure_zero(&res, sizeof(res));
    return rc;
}

int rsa_public_raw(const RsaKey *key, const uint8_t *in, size_t in_len,
                   uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (key == NULL)
        return CryptoErrParam;
    return rsa_raw_exponent(key, &key->e, in, in_len, out, out_cap, out_len);
}

int rsa_private_raw(const RsaKey *key, const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (key == NULL)
        return CryptoErrParam;
    if (!key->has_private)
        return CryptoErrKey;

    if (!bn_is_zero(&key->dp) && !bn_is_zero(&key->dq) &&
        !bn_is_zero(&key->qinv))
        return rsa_raw_crt(key, in, in_len, out, out_cap, out_len);
    return rsa_raw_exponent(key, &key->d, in, in_len, out, out_cap, out_len);
}
