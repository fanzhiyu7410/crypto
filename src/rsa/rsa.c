#include "rsa/rsa.h"

#include "bignum/mont_ifma.h"
#include "common/common.h"
#include "common/ct.h"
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

/* 2^{32·k} mod m 的 Montgomery 形式（k = m 的肢数） */
static int twok_mont(Bn *r, const Mont *ctx)
{
    Bn t, w;

    bn_init(&t);
    t.limb[ctx->n] = 1;
    t.n = ctx->n + 1;
    if (bn_ct_mod(&w, &t, &ctx->mod) != 0)
        return -1;
    mont_to(r, &w, ctx);
    cl_secure_zero(&w, sizeof(w));
    return 0;
}

/*
 * r = a·R mod m（Montgomery 形式），a 任意长。按 m 的肢数切块做 Horner，
 * 时间只与肢数有关：模数是秘密素数，不能用试商除法。
 */
static void to_mont_wide(Bn *r, const Bn *a, const Bn *twok, const Mont *ctx)
{
    const int n = ctx->n;
    Bn acc, part;
    int lo, i, first = 1;

    bn_init(&acc);
    for (lo = a->n > 0 ? (a->n - 1) / n * n : 0; lo >= 0; lo -= n) {
        bn_init(&part);
        for (i = 0; i < n && lo + i < a->n; i++)
            part.limb[i] = a->limb[lo + i];
        part.n = n;
        mont_to(&part, &part, ctx);
        if (first) {
            bn_copy(&acc, &part);
            first = 0;
            continue;
        }
        mont_mul(&acc, &acc, twok, ctx);
        mont_add(&acc, &acc, &part, ctx);
    }
    bn_copy(r, &acc);
    cl_secure_zero(&acc, sizeof(acc));
    cl_secure_zero(&part, sizeof(part));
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
        if (twok_mont(&key->twok_mod_p_mont, &key->mont_p) != 0 ||
            twok_mont(&key->twok_mod_q_mont, &key->mont_q) != 0)
            return CryptoErrInternal;
        key->mont_pq_ready = 1;
    }
    return CryptoOK;
}

/* p 是奇数且大于 1；只公开这个判断 */
static int odd_prime_shape(const Bn *p)
{
    uint32_t odd = p->limb[0] & 1u;

    CL_CT_PUBLIC(&odd, sizeof(odd));
    return p->n > 0 && odd != 0 && !(p->n == 1 && p->limb[0] == 1);
}

int rsa_fill_crt(RsaKey *key)
{
    Bn pm1, qm1, qr, one;
    int rc;

    if (key == NULL || !key->has_private)
        return CryptoErrKey;
    if (!odd_prime_shape(&key->p) || !odd_prime_shape(&key->q))
        return CryptoErrKey;

    bn_copy(&pm1, &key->p);
    bn_copy(&qm1, &key->q);
    pm1.limb[0] ^= 1u;
    qm1.limb[0] ^= 1u;
    rc = CryptoErrInternal;
    if (bn_ct_mod(&key->dp, &key->d, &pm1) != 0 ||
        bn_ct_mod(&key->dq, &key->d, &qm1) != 0)
        goto done;
    rc = rsa_prepare_mont(key);
    if (rc != CryptoOK)
        goto done;

    /* qinv = q^(p-2) mod p：p 是素数，用常数时间模幂代替扩展欧几里得 */
    to_mont_wide(&qr, &key->q, &key->twok_mod_p_mont, &key->mont_p);
    mont_from(&qm1, &qr, &key->mont_p);
    bn_sub_u32(&pm1, &pm1, 1);
    rc = bn_mod_exp_mont_ct(&key->qinv, &qm1, &pm1, &key->mont_p);
    if (rc != CryptoOK)
        goto done;
    /* 验算 q·qinv = 1，p 不是素数时在这里拒绝 */
    mont_mul(&qr, &qr, &key->qinv, &key->mont_p);
    bn_set_u32(&one, 1);
    if (!bn_ct_eq(&qr, &one))
        rc = CryptoErrKey;

done:
    cl_secure_zero(&pm1, sizeof(pm1));
    cl_secure_zero(&qm1, sizeof(qm1));
    cl_secure_zero(&qr, sizeof(qr));
    return rc;
}

/* 除数写成常量，编译器用乘法实现，避开耗时随操作数变化的除法指令 */
static uint32_t mod_e(const Bn *a)
{
    uint64_t rem = 0;
    int i;

    for (i = a->n - 1; i >= 0; i--)
        rem = ((rem << 32) | a->limb[i]) % RSA_E;
    return (uint32_t)rem;
}

static void div_e(Bn *q, const Bn *a)
{
    uint64_t rem = 0;
    int i;

    bn_init(q);
    for (i = a->n - 1; i >= 0; i--) {
        const uint64_t cur = (rem << 32) | a->limb[i];

        q->limb[i] = (uint32_t)(cur / RSA_E);
        rem = cur % RSA_E;
    }
    q->n = a->n;
    bn_ct_normalize(q);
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
        /* rounds<=0：按位数自适应（见 bn_is_prime） */
        rc = bn_random_prime(&tmp.p, (int)(bits / 2), 0);
        if (rc != CryptoOK)
            goto fail;
        rc = bn_random_prime(&tmp.q, (int)(bits / 2), 0);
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

        if (mod_e(&pm1) == 0 || mod_e(&qm1) == 0)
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

    /*
     * d = e^{-1} mod phi = (k·phi + 1) / e，其中 k·phi = -1 (mod e)。
     * k 泄露 phi mod e，所以试完全部候选，不提前退出。
     */
    r = mod_e(&phi);
    k = 0;
    {
        uint32_t acc = 1, i;

        for (i = 1; i < RSA_E; i++) {
            acc = (acc + r) % RSA_E;
            k |= i & (uint32_t)cl_ct_mask((uint64_t)((uint64_t)acc - 1u) >> 63);
        }
    }
    if (k == 0 || bn_mul_u32(&num, &phi, k) != 0) {
        rc = CryptoErrInternal;
        goto fail;
    }
    bn_add_u32(&num, &num, 1);
    div_e(&tmp.d, &num);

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
    else if (exp == &key->d)
        rc = bn_mod_exp_mont_ct(&c, &m, exp, &key->mont_n);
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
    Bn m, cp, cq, m1, m2, h, t, res;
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

    to_mont_wide(&t, &m, &key->twok_mod_p_mont, &key->mont_p);
    mont_from(&cp, &t, &key->mont_p);
    to_mont_wide(&t, &m, &key->twok_mod_q_mont, &key->mont_q);
    mont_from(&cq, &t, &key->mont_q);

    {
        int n52 = cl_ifma_n52_for_n64(key->mont_p.mod_u64_n);

        /* n52=20/30/40：CRT 双流（40 在独立 TU） */
        if (cl_mont_ifma_available() &&
            key->mont_p.mod_u64_n == key->mont_q.mod_u64_n && n52 > 0 &&
            n52 <= 40) {
            rc = bn_mod_exp_mont_crt2(&m1, &m2, &cp, &cq, &key->dp, &key->dq,
                                      &key->mont_p, &key->mont_q);
            if (rc != CryptoOK)
                goto done;
        } else {
            rc = bn_mod_exp_mont_ct(&m1, &cp, &key->dp, &key->mont_p);
            if (rc != CryptoOK)
                goto done;
            rc = bn_mod_exp_mont_ct(&m2, &cq, &key->dq, &key->mont_q);
            if (rc != CryptoOK)
                goto done;
        }
    }

    /*
     * h = qinv·(m1 - m2) mod p。差取 Montgomery 形式，乘上普通形式的 qinv
     * 正好得到普通形式。导入的密钥可能 p < q，m2 未必小于 p，故一律约减。
     */
    to_mont_wide(&h, &m2, &key->twok_mod_p_mont, &key->mont_p);
    mont_to(&t, &m1, &key->mont_p);
    mont_sub(&t, &t, &h, &key->mont_p);
    mont_mul(&h, &key->qinv, &t, &key->mont_p);
    if (bn_ct_mul_add(&res, &h, key->p.n, &key->q, key->q.n, &m2) != 0) {
        rc = CryptoErrInternal;
        goto done;
    }

    /* 用公钥回验：CRT 任一半出错（硬件故障、不一致的 dp/dq/qinv）时，
     * 输出错误结果会直接泄露素因子 */
    rc = rsa_ensure_mont_n(key);
    if (rc == CryptoOK) {
        if (key->e.n == 1)
            rc = bn_mod_exp_u32_mont(&t, &res, key->e.limb[0], &key->mont_n);
        else
            rc = bn_mod_exp_mont(&t, &res, &key->e, &key->mont_n);
    }
    if (rc != CryptoOK)
        goto done;
    if (!bn_ct_eq(&t, &m)) {
        rc = CryptoErrInternal;
        goto done;
    }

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
