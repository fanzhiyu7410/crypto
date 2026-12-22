#include "rsa/rsa.h"

#include "common/ct.h"
#include "common/mem.h"
#include "common/random.h"
#include "digest/digest_internal.h"

#include <string.h>

#define RSA_MAX_BYTES (BN_LIMBS * 4)

/* ------------------------------------------------------------------------- */
/* DigestInfo 固定前缀 (不含哈希本体; 本库零 ASN.1 编码器)                      */
/* ------------------------------------------------------------------------- */

typedef struct {
    DigestAlgorithm digest;
    const uint8_t *prefix;
    size_t prefix_len;
} DigestInfoPrefix;

/* RFC 8017 / 常见实现使用的 DigestInfo DER 前缀 */
static const uint8_t DI_MD5[] = {
    0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
    0x02, 0x05, 0x05, 0x00, 0x04, 0x10
};
static const uint8_t DI_SHA1[] = {
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05,
    0x00, 0x04, 0x14
};
static const uint8_t DI_SHA224[] = {
    0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x04, 0x05, 0x00, 0x04, 0x1c
};
static const uint8_t DI_SHA256[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
};
static const uint8_t DI_SHA384[] = {
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30
};
static const uint8_t DI_SHA512[] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40
};
static const uint8_t DI_SHA512_224[] = {
    0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x05, 0x05, 0x00, 0x04, 0x1c
};
static const uint8_t DI_SHA512_256[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x06, 0x05, 0x00, 0x04, 0x20
};
static const uint8_t DI_SHA3_224[] = {
    0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x07, 0x05, 0x00, 0x04, 0x1c
};
static const uint8_t DI_SHA3_256[] = {
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x08, 0x05, 0x00, 0x04, 0x20
};
static const uint8_t DI_SHA3_384[] = {
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x09, 0x05, 0x00, 0x04, 0x30
};
static const uint8_t DI_SHA3_512[] = {
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
    0x04, 0x02, 0x0a, 0x05, 0x00, 0x04, 0x40
};
/* SM3 OID 1.2.156.10197.1.401 */
static const uint8_t DI_SM3[] = {
    0x30, 0x2e, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x81, 0x1c, 0xcf, 0x55, 0x01,
    0x83, 0x11, 0x05, 0x00, 0x04, 0x20
};

static const DigestInfoPrefix DIGEST_INFO[] = {
    { DigestMD5, DI_MD5, sizeof(DI_MD5) },
    { DigestSHA1, DI_SHA1, sizeof(DI_SHA1) },
    { DigestSHA224, DI_SHA224, sizeof(DI_SHA224) },
    { DigestSHA256, DI_SHA256, sizeof(DI_SHA256) },
    { DigestSHA384, DI_SHA384, sizeof(DI_SHA384) },
    { DigestSHA512, DI_SHA512, sizeof(DI_SHA512) },
    { DigestSHA512_224, DI_SHA512_224, sizeof(DI_SHA512_224) },
    { DigestSHA512_256, DI_SHA512_256, sizeof(DI_SHA512_256) },
    { DigestSHA3_224, DI_SHA3_224, sizeof(DI_SHA3_224) },
    { DigestSHA3_256, DI_SHA3_256, sizeof(DI_SHA3_256) },
    { DigestSHA3_384, DI_SHA3_384, sizeof(DI_SHA3_384) },
    { DigestSHA3_512, DI_SHA3_512, sizeof(DI_SHA3_512) },
    { DigestSM3, DI_SM3, sizeof(DI_SM3) },
};

static const DigestInfoPrefix *digest_info_prefix(DigestAlgorithm digest)
{
    size_t i;

    for (i = 0; i < sizeof(DIGEST_INFO) / sizeof(DIGEST_INFO[0]); i++) {
        if (DIGEST_INFO[i].digest == digest)
            return &DIGEST_INFO[i];
    }
    return NULL;
}

static int build_digest_info(uint8_t *out, size_t cap, size_t *out_len,
                             DigestAlgorithm digest, const uint8_t *hash)
{
    const DigestInfoPrefix *p = digest_info_prefix(digest);
    const DigestSpec *spec = digest_spec_for(digest);
    size_t total;

    if (p == NULL || spec == NULL)
        return CryptoErrAlgo;
    total = p->prefix_len + spec->digest_size;
    if (total > cap)
        return CryptoErrSize;
    memcpy(out, p->prefix, p->prefix_len);
    memcpy(out + p->prefix_len, hash, spec->digest_size);
    *out_len = total;
    return CryptoOK;
}

static void hash_msg(const DigestSpec *spec, const uint8_t *msg, size_t msg_len,
                     uint8_t *out)
{
    DigestCtx ctx;

    spec->init(&ctx);
    spec->update(&ctx, msg, msg_len);
    spec->final(&ctx, out);
}

/* ------------------------------------------------------------------------- */
/* 工具                                                                       */
/* ------------------------------------------------------------------------- */

/* x == 0 → 全 1，否则 0 */
static size_t ct_mask_zero(size_t x)
{
    return (size_t)cl_ct_mask((~x & (x - 1)) >> (sizeof(size_t) * 8 - 1));
}

/* a < b → 全 1，否则 0；两数都须小于 SIZE_MAX/2 */
static size_t ct_mask_lt(size_t a, size_t b)
{
    return (size_t)cl_ct_mask((a - b) >> (sizeof(size_t) * 8 - 1));
}

static int mgf1(const DigestSpec *spec, const uint8_t *seed, size_t seed_len,
                uint8_t *mask, size_t mask_len)
{
    uint8_t block[64];
    uint32_t counter = 0;
    size_t off = 0;

    while (off < mask_len) {
        uint8_t ctr[4];
        DigestCtx ctx;
        size_t take;

        ctr[0] = (uint8_t)(counter >> 24);
        ctr[1] = (uint8_t)(counter >> 16);
        ctr[2] = (uint8_t)(counter >> 8);
        ctr[3] = (uint8_t)counter;
        spec->init(&ctx);
        spec->update(&ctx, seed, seed_len);
        spec->update(&ctx, ctr, sizeof(ctr));
        spec->final(&ctx, block);

        take = mask_len - off;
        if (take > spec->digest_size)
            take = spec->digest_size;
        memcpy(mask + off, block, take);
        off += take;
        counter++;
    }
    cl_secure_zero(block, sizeof(block));
    return CryptoOK;
}

static void hash_pss(const DigestSpec *spec, const uint8_t *mhash,
                     const uint8_t *salt, size_t salt_len, uint8_t *out)
{
    static const uint8_t zero8[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    DigestCtx ctx;

    spec->init(&ctx);
    spec->update(&ctx, zero8, sizeof(zero8));
    spec->update(&ctx, mhash, spec->digest_size);
    spec->update(&ctx, salt, salt_len);
    spec->final(&ctx, out);
}

/* ------------------------------------------------------------------------- */
/* 签名                                                                       */
/* ------------------------------------------------------------------------- */

static int sign_v15(const RsaKey *key, DigestAlgorithm digest,
                    const uint8_t *hash, uint8_t *sig, size_t sig_cap,
                    size_t *sig_len)
{
    uint8_t t[128];
    uint8_t em[RSA_MAX_BYTES];
    size_t k = rsa_modulus_bytes(key);
    size_t tlen = 0;
    size_t ps;
    int rc;

    rc = build_digest_info(t, sizeof(t), &tlen, digest, hash);
    if (rc != CryptoOK)
        return rc;

    *sig_len = k;
    if (k < tlen + 11)
        return CryptoErrSize;

    ps = k - tlen - 3;
    em[0] = 0x00;
    em[1] = 0x01;
    memset(em + 2, 0xff, ps);
    em[2 + ps] = 0x00;
    memcpy(em + 3 + ps, t, tlen);

    return rsa_private_raw(key, em, k, sig, sig_cap, sig_len);
}

static int verify_v15(const RsaKey *key, DigestAlgorithm digest,
                      const uint8_t *hash, const uint8_t *sig, size_t sig_len)
{
    uint8_t t[128];
    uint8_t em[RSA_MAX_BYTES];
    size_t k = rsa_modulus_bytes(key);
    size_t tlen = 0;
    size_t i;
    size_t out_len = 0;
    int rc;

    if (sig_len != k)
        return CryptoErrAuth;

    rc = rsa_public_raw(key, sig, sig_len, em, k, &out_len);
    if (rc != CryptoOK)
        return CryptoErrAuth;

    rc = build_digest_info(t, sizeof(t), &tlen, digest, hash);
    if (rc != CryptoOK)
        return rc;

    if (em[0] != 0x00 || em[1] != 0x01)
        return CryptoErrAuth;
    i = 2;
    while (i < k && em[i] == 0xff)
        i++;
    if (i < 10 || i >= k || em[i] != 0x00)
        return CryptoErrAuth;
    if (k - i - 1 != tlen)
        return CryptoErrAuth;
    if (cl_ct_memcmp(em + i + 1, t, tlen) != 0)
        return CryptoErrAuth;
    return CryptoOK;
}

static int sign_pss(const RsaKey *key, const DigestSpec *spec,
                    const uint8_t *hash, uint32_t salt_len_req,
                    uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    uint8_t em[RSA_MAX_BYTES];
    uint8_t salt[RSA_MAX_BYTES];
    uint8_t h[64];
    uint8_t db_mask[RSA_MAX_BYTES];
    uint8_t *e;
    size_t k = rsa_modulus_bytes(key);
    int mod_bits = bn_bitlen(&key->n);
    size_t em_bits = (size_t)(mod_bits - 1);
    size_t em_len = (em_bits + 7) / 8;
    size_t unused = 8 * em_len - em_bits;
    size_t hlen = spec->digest_size;
    size_t slen = salt_len_req == 0 ? hlen : salt_len_req;
    size_t db_len;
    size_t i;
    int rc;

    *sig_len = k;
    if (em_len > k)
        return CryptoErrInternal;
    if (em_len < hlen + slen + 2)
        return CryptoErrSize;
    if (slen > sizeof(salt))
        return CryptoErrParam;

    if (slen > 0 && cl_random_bytes(salt, slen) != 0)
        return CryptoErrRandom;

    memset(em, 0, k);
    e = em + (k - em_len);

    db_len = em_len - hlen - 1;
    /* DB = PS(0x00) || 0x01 || salt */
    e[db_len - slen - 1] = 0x01;
    memcpy(e + db_len - slen, salt, slen);

    hash_pss(spec, hash, salt, slen, h);
    rc = mgf1(spec, h, hlen, db_mask, db_len);
    if (rc != CryptoOK)
        return rc;

    for (i = 0; i < db_len; i++)
        e[i] ^= db_mask[i];
    e[0] &= (uint8_t)(0xffu >> unused);

    memcpy(e + db_len, h, hlen);
    e[em_len - 1] = 0xbc;

    cl_secure_zero(salt, sizeof(salt));
    return rsa_private_raw(key, em, k, sig, sig_cap, sig_len);
}

static int verify_pss(const RsaKey *key, const DigestSpec *spec,
                      const uint8_t *hash, uint32_t salt_len_req,
                      const uint8_t *sig, size_t sig_len)
{
    uint8_t em_buf[RSA_MAX_BYTES];
    uint8_t db_mask[RSA_MAX_BYTES];
    uint8_t h2[64];
    uint8_t *em;
    size_t k = rsa_modulus_bytes(key);
    int mod_bits = bn_bitlen(&key->n);
    size_t em_bits = (size_t)(mod_bits - 1);
    size_t em_len = (em_bits + 7) / 8;
    size_t unused = 8 * em_len - em_bits;
    size_t hlen = spec->digest_size;
    size_t slen = salt_len_req == 0 ? hlen : salt_len_req;
    size_t db_len;
    size_t i;
    size_t out_len = 0;
    int ps_ok = 1;

    if (sig_len != k)
        return CryptoErrAuth;
    if (em_len > k)
        return CryptoErrAuth;
    if (em_len < hlen + slen + 2)
        return CryptoErrAuth;

    if (rsa_public_raw(key, sig, sig_len, em_buf, k, &out_len) != CryptoOK)
        return CryptoErrAuth;

    em = em_buf + (k - em_len);
    /* 模长 ≡ 1 (mod 8) 时 EM 比模数短一字节，多出的前导字节必须为 0 */
    if (em_len < k && em_buf[0] != 0)
        return CryptoErrAuth;
    if (em[em_len - 1] != 0xbc)
        return CryptoErrAuth;
    if ((em[0] & (uint8_t)(0xffu << (8 - unused))) != 0)
        return CryptoErrAuth;

    db_len = em_len - hlen - 1;
    if (mgf1(spec, em + db_len, hlen, db_mask, db_len) != CryptoOK)
        return CryptoErrAuth;

    for (i = 0; i < db_len; i++)
        em[i] ^= db_mask[i];
    em[0] &= (uint8_t)(0xffu >> unused);

    for (i = 0; i < db_len - slen - 1; i++) {
        if (em[i] != 0x00)
            ps_ok = 0;
    }
    if (!ps_ok || em[db_len - slen - 1] != 0x01)
        return CryptoErrAuth;

    hash_pss(spec, hash, em + db_len - slen, slen, h2);
    if (cl_ct_memcmp(em + db_len, h2, hlen) != 0)
        return CryptoErrAuth;
    return CryptoOK;
}

int rsa_sign_msg(const RsaKey *key, SignatureScheme scheme,
                 DigestAlgorithm digest, uint32_t salt_len,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig, size_t sig_cap, size_t *sig_len)
{
    const DigestSpec *spec = digest_spec_for(digest);
    uint8_t hash[64];
    size_t k;

    if (key == NULL || sig == NULL || sig_len == NULL)
        return CryptoErrParam;
    if (!key->has_private)
        return CryptoErrKey;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;
    if (spec == NULL)
        return CryptoErrAlgo;

    k = rsa_modulus_bytes(key);
    *sig_len = k;

    hash_msg(spec, msg, msg_len, hash);

    if (scheme == SignaturePKCS1v15)
        return sign_v15(key, digest, hash, sig, sig_cap, sig_len);
    if (scheme == SignaturePSS)
        return sign_pss(key, spec, hash, salt_len, sig, sig_cap, sig_len);
    return CryptoErrAlgo;
}

int rsa_verify_msg(const RsaKey *key, SignatureScheme scheme,
                   DigestAlgorithm digest, uint32_t salt_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len)
{
    const DigestSpec *spec = digest_spec_for(digest);
    uint8_t hash[64];

    if (key == NULL || sig == NULL)
        return CryptoErrParam;
    if (msg == NULL && msg_len > 0)
        return CryptoErrParam;
    if (spec == NULL)
        return CryptoErrAlgo;

    hash_msg(spec, msg, msg_len, hash);

    if (scheme == SignaturePKCS1v15)
        return verify_v15(key, digest, hash, sig, sig_len);
    if (scheme == SignaturePSS)
        return verify_pss(key, spec, hash, salt_len, sig, sig_len);
    return CryptoErrAlgo;
}

/* ------------------------------------------------------------------------- */
/* 加密                                                                       */
/* ------------------------------------------------------------------------- */

int rsa_encrypt_msg(const RsaKey *key, AsymmetricPadding padding,
                    DigestAlgorithm oaep_digest,
                    const uint8_t *label, size_t label_len,
                    const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t em[RSA_MAX_BYTES];
    uint8_t seed[64];
    uint8_t lhash[64];
    uint8_t mask[RSA_MAX_BYTES];
    const DigestSpec *spec;
    size_t k;
    size_t i;
    int rc;

    if (key == NULL || out == NULL || out_len == NULL)
        return CryptoErrParam;
    if (in == NULL && in_len > 0)
        return CryptoErrParam;
    if (label == NULL && label_len > 0)
        return CryptoErrParam;

    k = rsa_modulus_bytes(key);
    *out_len = k;
    if (out_cap < k)
        return CryptoErrSize;

    if (padding == AsymmetricPaddingPKCS1v15) {
        size_t ps;

        if (k < in_len + 11)
            return CryptoErrSize;
        ps = k - in_len - 3;
        em[0] = 0x00;
        em[1] = 0x02;
        if (cl_random_bytes(em + 2, ps) != 0)
            return CryptoErrRandom;
        for (i = 0; i < ps; i++) {
            while (em[2 + i] == 0) {
                if (cl_random_bytes(em + 2 + i, 1) != 0)
                    return CryptoErrRandom;
            }
        }
        em[2 + ps] = 0x00;
        if (in_len > 0)
            memcpy(em + 3 + ps, in, in_len);
        rc = rsa_public_raw(key, em, k, out, out_cap, out_len);
        cl_secure_zero(em, sizeof(em));
        return rc;
    }

    if (padding == AsymmetricPaddingOAEP) {
        size_t hlen;
        size_t db_len;

        spec = digest_spec_for(oaep_digest);
        if (spec == NULL)
            return CryptoErrAlgo;
        hlen = spec->digest_size;
        if (k < 2 * hlen + 2)
            return CryptoErrSize;
        if (in_len > k - 2 * hlen - 2)
            return CryptoErrSize;

        hash_msg(spec, label, label_len, lhash);

        db_len = k - hlen - 1;
        memset(em, 0, db_len);
        memcpy(em, lhash, hlen);
        em[db_len - in_len - 1] = 0x01;
        if (in_len > 0)
            memcpy(em + db_len - in_len, in, in_len);

        if (cl_random_bytes(seed, hlen) != 0)
            return CryptoErrRandom;

        rc = mgf1(spec, seed, hlen, mask, db_len);
        if (rc != CryptoOK)
            return rc;
        for (i = 0; i < db_len; i++)
            em[i] ^= mask[i];

        rc = mgf1(spec, em, db_len, mask, hlen);
        if (rc != CryptoOK)
            return rc;
        for (i = 0; i < hlen; i++)
            seed[i] ^= mask[i];

        /* EM = 0x00 || maskedSeed || maskedDB */
        {
            uint8_t masked_db[RSA_MAX_BYTES];

            memcpy(masked_db, em, db_len);
            em[0] = 0x00;
            memcpy(em + 1, seed, hlen);
            memcpy(em + 1 + hlen, masked_db, db_len);
            cl_secure_zero(masked_db, sizeof(masked_db));
        }

        rc = rsa_public_raw(key, em, k, out, out_cap, out_len);
        cl_secure_zero(em, sizeof(em));
        cl_secure_zero(mask, sizeof(mask));
        cl_secure_zero(seed, sizeof(seed));
        return rc;
    }

    return CryptoErrAlgo;
}

int rsa_decrypt_msg(const RsaKey *key, AsymmetricPadding padding,
                    DigestAlgorithm oaep_digest,
                    const uint8_t *label, size_t label_len,
                    const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t em[RSA_MAX_BYTES];
    uint8_t db[RSA_MAX_BYTES];
    uint8_t lhash[64];
    uint8_t mask[RSA_MAX_BYTES];
    const DigestSpec *spec;
    size_t k;
    size_t i;
    size_t sep;
    size_t msg_len;
    size_t get_len = 0;
    int rc;

    if (key == NULL || in == NULL || out == NULL || out_len == NULL)
        return CryptoErrParam;
    if (!key->has_private)
        return CryptoErrKey;
    if (label == NULL && label_len > 0)
        return CryptoErrParam;

    k = rsa_modulus_bytes(key);
    if (in_len != k)
        return CryptoErrSize;
    if (out_cap < k) {
        *out_len = k;
        return CryptoErrSize;
    }

    rc = rsa_private_raw(key, in, in_len, em, k, &get_len);
    if (rc != CryptoOK) {
        rc = CryptoErrPadding;
        goto done;
    }

    /* 以下填充检查不得提前返回：任何可区分的耗时都会成为填充预言机 */
    if (padding == AsymmetricPaddingPKCS1v15) {
        size_t good = ct_mask_zero(em[0]) & ct_mask_zero((size_t)em[1] ^ 2u);
        size_t found = 0;

        sep = 0;
        for (i = 2; i < k; i++) {
            size_t z = ct_mask_zero(em[i]);

            sep |= i & z & ~found;
            found |= z;
        }
        good &= found & ~ct_mask_lt(sep, 10);
        CL_CT_PUBLIC(&good, sizeof(good)); /* 成败与明文长度是接口的输出 */
        CL_CT_PUBLIC(&sep, sizeof(sep));
        if (!good) {
            rc = CryptoErrPadding;
            goto done;
        }
        msg_len = k - sep - 1;
        if (msg_len > 0)
            memcpy(out, em + sep + 1, msg_len);
        *out_len = msg_len;
        rc = CryptoOK;
        goto done;
    }

    if (padding == AsymmetricPaddingOAEP) {
        size_t hlen, db_len, good, found;

        spec = digest_spec_for(oaep_digest);
        if (spec == NULL) {
            rc = CryptoErrAlgo;
            goto done;
        }
        hlen = spec->digest_size;
        if (k < 2 * hlen + 2) {
            rc = CryptoErrPadding;
            goto done;
        }
        db_len = k - hlen - 1;
        good = ct_mask_zero(em[0]);

        memcpy(db, em + 1 + hlen, db_len);
        rc = mgf1(spec, db, db_len, mask, hlen);
        if (rc != CryptoOK)
            goto done;
        for (i = 0; i < hlen; i++)
            em[1 + i] ^= mask[i]; /* seed */

        rc = mgf1(spec, em + 1, hlen, mask, db_len);
        if (rc != CryptoOK)
            goto done;
        for (i = 0; i < db_len; i++)
            db[i] ^= mask[i]; /* DB */

        hash_msg(spec, label, label_len, lhash);
        good &= ct_mask_zero((size_t)cl_ct_memcmp(db, lhash, hlen));

        /* PS(0x00…) 之后首个非零字节必须是 0x01 */
        sep = 0;
        found = 0;
        for (i = hlen; i < db_len; i++) {
            size_t nz = ~ct_mask_zero(db[i]);
            size_t first = nz & ~found;

            sep |= i & first;
            good &= ~first | ct_mask_zero((size_t)db[i] ^ 1u);
            found |= nz;
        }
        good &= found;
        CL_CT_PUBLIC(&good, sizeof(good)); /* 成败与明文长度是接口的输出 */
        CL_CT_PUBLIC(&sep, sizeof(sep));
        if (!good) {
            rc = CryptoErrPadding;
            goto done;
        }

        msg_len = db_len - sep - 1;
        if (msg_len > 0)
            memcpy(out, db + sep + 1, msg_len);
        *out_len = msg_len;
        rc = CryptoOK;
        goto done;
    }
    rc = CryptoErrAlgo;

done:
    cl_secure_zero(em, sizeof(em));
    cl_secure_zero(db, sizeof(db));
    cl_secure_zero(mask, sizeof(mask));
    return rc;
}
