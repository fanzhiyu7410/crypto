#include "test_ecc_bridge.h"
#include "test_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int der_len_bytes(size_t len)
{
    if (len < 0x80)
        return 1;
    if (len <= 0xff)
        return 2;
    return 3;
}

static void der_put_len(uint8_t *p, size_t len, size_t *used)
{
    if (len < 0x80) {
        p[0] = (uint8_t)len;
        *used = 1;
        return;
    }
    if (len <= 0xff) {
        p[0] = 0x81;
        p[1] = (uint8_t)len;
        *used = 2;
        return;
    }
    p[0] = 0x82;
    p[1] = (uint8_t)(len >> 8);
    p[2] = (uint8_t)len;
    *used = 3;
}

static int der_put_int(uint8_t *buf, size_t cap, size_t *pos,
                       const uint8_t *mag, size_t mag_len)
{
    size_t i = 0;
    size_t content;
    size_t lused = 0;
    int lead = 0;

    while (i + 1 < mag_len && mag[i] == 0)
        i++;
    if (i < mag_len && (mag[i] & 0x80))
        lead = 1;
    content = (mag_len - i) + (size_t)lead;
    if (content == 0) {
        content = 1;
        lead = 0;
        i = mag_len;
    }
    if (*pos + 1 + (size_t)der_len_bytes(content) + content > cap)
        return -1;
    buf[(*pos)++] = 0x02;
    der_put_len(buf + *pos, content, &lused);
    *pos += lused;
    if (lead)
        buf[(*pos)++] = 0x00;
    if (i < mag_len) {
        memcpy(buf + *pos, mag + i, mag_len - i);
        *pos += mag_len - i;
    } else {
        buf[(*pos)++] = 0x00;
    }
    return 0;
}

static int der_read_len(const uint8_t *p, size_t avail, size_t *len, size_t *used)
{
    size_t n;
    size_t i;
    size_t v = 0;

    if (avail < 1)
        return -1;
    if (!(p[0] & 0x80)) {
        *len = p[0];
        *used = 1;
        return 0;
    }
    n = (size_t)(p[0] & 0x7f);
    if (n == 0 || n > 2 || avail < 1 + n)
        return -1;
    for (i = 0; i < n; i++)
        v = (v << 8) | p[1 + i];
    *len = v;
    *used = 1 + n;
    return 0;
}

static int der_read_int(const uint8_t **pp, size_t *remain,
                        uint8_t *out, size_t cap, size_t *out_len)
{
    const uint8_t *p = *pp;
    size_t rem = *remain;
    size_t len = 0;
    size_t lused = 0;
    size_t i = 0;

    if (rem < 2 || p[0] != 0x02)
        return -1;
    if (der_read_len(p + 1, rem - 1, &len, &lused) != 0)
        return -1;
    if (1 + lused + len > rem)
        return -1;
    p += 1 + lused;
    while (i + 1 < len && p[i] == 0x00)
        i++;
    if (len - i > cap)
        return -1;
    memcpy(out, p + i, len - i);
    *out_len = len - i == 0 ? 1 : len - i;
    if (len - i == 0)
        out[0] = 0;
    *pp = p + len;
    *remain = rem - (1 + lused + len);
    return 0;
}

int tu_ecdsa_raw_to_der(const uint8_t *raw, size_t raw_len,
                        uint8_t *der, size_t der_cap, size_t *der_len)
{
    size_t half;
    uint8_t body[256];
    size_t pos = 0;
    size_t lused = 0;

    if (raw == NULL || der == NULL || der_len == NULL || (raw_len & 1) != 0)
        return -1;
    half = raw_len / 2;
    if (der_put_int(body, sizeof(body), &pos, raw, half) != 0 ||
        der_put_int(body, sizeof(body), &pos, raw + half, half) != 0)
        return -1;
    if (1 + (size_t)der_len_bytes(pos) + pos > der_cap)
        return -1;
    der[0] = 0x30;
    der_put_len(der + 1, pos, &lused);
    memcpy(der + 1 + lused, body, pos);
    *der_len = 1 + lused + pos;
    return 0;
}

int tu_ecdsa_der_to_raw(const uint8_t *der, size_t der_len,
                        size_t field_len,
                        uint8_t *raw, size_t raw_cap, size_t *raw_len)
{
    const uint8_t *p = der;
    size_t rem = der_len;
    size_t len = 0;
    size_t lused = 0;
    uint8_t r[CRYPTO_ECC_MAX_BYTES];
    uint8_t s[CRYPTO_ECC_MAX_BYTES];
    size_t rlen = 0, slen = 0;

    if (der == NULL || raw == NULL || raw_len == NULL)
        return -1;
    if (2 * field_len > raw_cap)
        return -1;
    if (rem < 2 || p[0] != 0x30)
        return -1;
    if (der_read_len(p + 1, rem - 1, &len, &lused) != 0)
        return -1;
    p += 1 + lused;
    rem = len;
    if (der_read_int(&p, &rem, r, sizeof(r), &rlen) != 0 ||
        der_read_int(&p, &rem, s, sizeof(s), &slen) != 0)
        return -1;
    if (rlen > field_len || slen > field_len)
        return -1;
    memset(raw, 0, 2 * field_len);
    memcpy(raw + (field_len - rlen), r, rlen);
    memcpy(raw + field_len + (field_len - slen), s, slen);
    *raw_len = 2 * field_len;
    return 0;
}

static const uint8_t *curve_oid(AsymmetricAlgorithm alg, size_t *len)
{
    static const uint8_t OID_P256[] = {
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
    };
    static const uint8_t OID_P384[] = {
        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22
    };
    static const uint8_t OID_P521[] = {
        0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23
    };

    switch (alg) {
    case AsymmetricECC256:
        *len = sizeof(OID_P256);
        return OID_P256;
    case AsymmetricECC384:
        *len = sizeof(OID_P384);
        return OID_P384;
    case AsymmetricECC512:
        *len = sizeof(OID_P521);
        return OID_P521;
    default:
        *len = 0;
        return NULL;
    }
}

static size_t field_len_of(AsymmetricAlgorithm alg)
{
    switch (alg) {
    case AsymmetricECC256:
        return 32;
    case AsymmetricECC384:
        return 48;
    case AsymmetricECC512:
        return 66;
    default:
        return 0;
    }
}

static int encode_sec1_private(const CryptoEccKeyBlob *b,
                               uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t body[512];
    uint8_t pub[1 + 2 * CRYPTO_ECC_MAX_BYTES];
    uint8_t bit[8 + 2 * CRYPTO_ECC_MAX_BYTES];
    const uint8_t *oid;
    size_t oid_len = 0;
    size_t flen = field_len_of(b->algorithm);
    size_t pos = 0;
    size_t lused = 0;
    size_t pub_len;
    size_t bit_len;

    oid = curve_oid(b->algorithm, &oid_len);
    if (oid == NULL || flen == 0 || b->d_len > flen)
        return -1;

    /* version = 1 */
    body[pos++] = 0x02;
    body[pos++] = 0x01;
    body[pos++] = 0x01;

    /* privateKey OCTET STRING */
    body[pos++] = 0x04;
    der_put_len(body + pos, flen, &lused);
    pos += lused;
    memset(body + pos, 0, flen);
    memcpy(body + pos + (flen - b->d_len), b->d, b->d_len);
    pos += flen;

    /* [0] EXPLICIT curve OID */
    body[pos++] = 0xa0;
    der_put_len(body + pos, oid_len, &lused);
    pos += lused;
    memcpy(body + pos, oid, oid_len);
    pos += oid_len;

    /* public point 04||X||Y */
    pub[0] = 0x04;
    memset(pub + 1, 0, 2 * flen);
    memcpy(pub + 1 + (flen - b->qx_len), b->qx, b->qx_len);
    memcpy(pub + 1 + flen + (flen - b->qy_len), b->qy, b->qy_len);
    pub_len = 1 + 2 * flen;

    /* BIT STRING */
    bit[0] = 0x03;
    der_put_len(bit + 1, 1 + pub_len, &lused);
    bit[1 + lused] = 0x00;
    memcpy(bit + 1 + lused + 1, pub, pub_len);
    bit_len = 1 + lused + 1 + pub_len;

    /* [1] EXPLICIT publicKey */
    body[pos++] = 0xa1;
    der_put_len(body + pos, bit_len, &lused);
    pos += lused;
    memcpy(body + pos, bit, bit_len);
    pos += bit_len;

    if (1 + (size_t)der_len_bytes(pos) + pos > cap)
        return -1;
    out[0] = 0x30;
    der_put_len(out + 1, pos, &lused);
    memcpy(out + 1 + lused, body, pos);
    *out_len = 1 + lused + pos;
    return 0;
}

int tu_ecc_write_openssl_pem(const CryptoKey *key,
                             const char *priv_path,
                             const char *pub_path)
{
    CryptoEccKeyBlob blob;
    uint8_t der[768];
    size_t der_len = 0;
    char cmd[4096];
    const char *der_path;

    if (crypto_key_export_ecc(key, 1, &blob) != CryptoOK)
        return -1;
    if (encode_sec1_private(&blob, der, sizeof(der), &der_len) != 0)
        return -1;
    der_path = tu_tmp_path("ecc_bridge.der");
    if (tu_write_file(der_path, der, der_len) != 0)
        return -1;
    snprintf(cmd, sizeof(cmd),
             "openssl ec -inform DER -in \"%s\" -out \"%s\"",
             der_path, priv_path);
    if (!tu_run(cmd))
        return -1;
    snprintf(cmd, sizeof(cmd),
             "openssl ec -in \"%s\" -pubout -out \"%s\"",
             priv_path, pub_path);
    return tu_run(cmd) ? 0 : -1;
}

static int parse_openssl_ec_text(const char *text, CryptoEccKeyBlob *blob,
                                 size_t flen)
{
    const char *p;
    const char *labels[] = {
        "priv:", "pub:", NULL
    };
    /* OpenSSL text layout varies; use a simpler approach via ASN.1 DER */
    (void)text;
    (void)blob;
    (void)flen;
    (void)p;
    (void)labels;
    return -1;
}

int tu_ecc_import_openssl_pem(const char *priv_path,
                              AsymmetricAlgorithm algorithm,
                              CryptoKey **key_out)
{
    char cmd[4096];
    const char *der_path;
    const char *txt_path;
    uint8_t *der = NULL;
    size_t der_len = 0;
    CryptoEccKeyBlob blob;
    size_t flen = field_len_of(algorithm);
    const uint8_t *p;
    size_t rem;
    size_t len = 0, lused = 0;
    uint8_t tmp[CRYPTO_ECC_MAX_BYTES];
    size_t tlen = 0;
    int found_priv = 0;
    int found_pub = 0;

    if (priv_path == NULL || key_out == NULL || flen == 0)
        return -1;
    *key_out = NULL;
    memset(&blob, 0, sizeof(blob));
    blob.algorithm = algorithm;

    der_path = tu_tmp_path("ecc_ossl.der");
    txt_path = tu_tmp_path("ecc_ossl.txt");
    (void)txt_path;
    (void)parse_openssl_ec_text;

    snprintf(cmd, sizeof(cmd),
             "openssl ec -in \"%s\" -outform DER -out \"%s\"",
             priv_path, der_path);
    if (!tu_run(cmd))
        return -1;
    if (tu_read_file(der_path, &der, &der_len) != 0)
        return -1;

    /* 解析 SEC1 ECPrivateKey: SEQUENCE { ver, OCTET STRING d, ... optional pub } */
    p = der;
    rem = der_len;
    if (rem < 2 || p[0] != 0x30)
        goto fail;
    if (der_read_len(p + 1, rem - 1, &len, &lused) != 0)
        goto fail;
    p += 1 + lused;
    rem = len;

    /* version */
    if (der_read_int(&p, &rem, tmp, sizeof(tmp), &tlen) != 0)
        goto fail;

    /* privateKey OCTET STRING */
    if (rem < 2 || p[0] != 0x04)
        goto fail;
    if (der_read_len(p + 1, rem - 1, &len, &lused) != 0)
        goto fail;
    p += 1 + lused;
    rem -= 1 + lused;
    if (len > flen || len > rem)
        goto fail;
    memset(blob.d, 0, flen);
    memcpy(blob.d + (flen - len), p, len);
    blob.d_len = flen;
    p += len;
    rem -= len;
    found_priv = 1;

    while (rem > 0) {
        uint8_t tag = p[0];
        size_t clen = 0;

        if (der_read_len(p + 1, rem - 1, &clen, &lused) != 0)
            break;
        if (1 + lused + clen > rem)
            break;
        if (tag == 0xa1) {
            const uint8_t *q = p + 1 + lused;
            size_t qrem = clen;
            size_t blen = 0, blused = 0;

            /* BIT STRING */
            if (qrem >= 2 && q[0] == 0x03 &&
                der_read_len(q + 1, qrem - 1, &blen, &blused) == 0 &&
                1 + blused + blen <= qrem && blen >= 1 + 1 + 2 * flen) {
                const uint8_t *bits = q + 1 + blused + 1; /* skip unused-bits */
                if (bits[0] == 0x04) {
                    memcpy(blob.qx, bits + 1, flen);
                    memcpy(blob.qy, bits + 1 + flen, flen);
                    blob.qx_len = flen;
                    blob.qy_len = flen;
                    found_pub = 1;
                }
            }
        }
        p += 1 + lused + clen;
        rem -= 1 + lused + clen;
    }

    free(der);
    der = NULL;
    if (!found_priv)
        return -1;

    if (!found_pub) {
        /* 无私钥公钥时用 openssl 导出公钥点再解析较复杂; 要求 DER 含公钥 */
        return -1;
    }

    blob.has_private = 1;
    if (crypto_key_import_ecc(&blob, key_out) != CryptoOK)
        return -1;
    return 0;

fail:
    free(der);
    return -1;
}
