#include "test_rsa_bridge.h"
#include "test_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------- 极简 DER (仅测试) ---------- */

static int der_len_bytes(size_t len)
{
    if (len < 0x80)
        return 1;
    if (len <= 0xff)
        return 2;
    return 3;
}

static int der_put_len(uint8_t *p, size_t len, size_t *used)
{
    if (len < 0x80) {
        p[0] = (uint8_t)len;
        *used = 1;
        return 0;
    }
    if (len <= 0xff) {
        p[0] = 0x81;
        p[1] = (uint8_t)len;
        *used = 2;
        return 0;
    }
    p[0] = 0x82;
    p[1] = (uint8_t)(len >> 8);
    p[2] = (uint8_t)len;
    *used = 3;
    return 0;
}

static int der_put_int(uint8_t *buf, size_t cap, size_t *pos,
                       const uint8_t *mag, size_t mag_len)
{
    size_t i = 0;
    size_t content;
    size_t hdr;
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
    hdr = 1 + (size_t)der_len_bytes(content);
    if (*pos + hdr + content > cap)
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

static int der_put_u32(uint8_t *buf, size_t cap, size_t *pos, uint32_t v)
{
    uint8_t tmp[5];
    size_t n = 0;
    uint32_t t = v;

    if (t == 0) {
        tmp[0] = 0;
        n = 1;
    } else {
        while (t) {
            tmp[4 - n] = (uint8_t)(t & 0xff);
            t >>= 8;
            n++;
        }
        memmove(tmp, tmp + (5 - n), n);
    }
    return der_put_int(buf, cap, pos, tmp, n);
}

static int encode_pkcs1_private(const CryptoRsaKeyBlob *b,
                                uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t body[4096];
    size_t pos = 0;
    size_t lused = 0;
    size_t total;

    if (der_put_u32(body, sizeof(body), &pos, 0) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->n, b->n_len) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->e, b->e_len) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->d, b->d_len) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->p, b->p_len) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->q, b->q_len) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->dp, b->dp_len) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->dq, b->dq_len) != 0 ||
        der_put_int(body, sizeof(body), &pos, b->qinv, b->qinv_len) != 0)
        return -1;

    total = 1 + (size_t)der_len_bytes(pos) + pos;
    if (total > cap)
        return -1;
    out[0] = 0x30;
    der_put_len(out + 1, pos, &lused);
    memcpy(out + 1 + lused, body, pos);
    *out_len = 1 + lused + pos;
    return 0;
}

static int der_read_len(const uint8_t *p, size_t avail, size_t *len, size_t *used)
{
    if (avail < 1)
        return -1;
    if (!(p[0] & 0x80)) {
        *len = p[0];
        *used = 1;
        return 0;
    }
    {
        size_t n = (size_t)(p[0] & 0x7f);
        size_t i;
        size_t v = 0;

        if (n == 0 || n > 2 || avail < 1 + n)
            return -1;
        for (i = 0; i < n; i++)
            v = (v << 8) | p[1 + i];
        *len = v;
        *used = 1 + n;
        return 0;
    }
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
    *out_len = len - i;
    if (*out_len == 0) {
        out[0] = 0;
        *out_len = 1;
    }
    *pp = p + len;
    *remain = rem - (1 + lused + len);
    return 0;
}

static int decode_pkcs1_private(const uint8_t *der, size_t der_len,
                                CryptoRsaKeyBlob *blob)
{
    const uint8_t *p = der;
    size_t rem = der_len;
    size_t len = 0;
    size_t lused = 0;
    uint8_t version[8];
    size_t vlen = 0;

    memset(blob, 0, sizeof(*blob));
    if (rem < 2 || p[0] != 0x30)
        return -1;
    if (der_read_len(p + 1, rem - 1, &len, &lused) != 0)
        return -1;
    if (1 + lused + len > rem)
        return -1;
    p += 1 + lused;
    rem = len;

    if (der_read_int(&p, &rem, version, sizeof(version), &vlen) != 0 ||
        der_read_int(&p, &rem, blob->n, sizeof(blob->n), &blob->n_len) != 0 ||
        der_read_int(&p, &rem, blob->e, sizeof(blob->e), &blob->e_len) != 0 ||
        der_read_int(&p, &rem, blob->d, sizeof(blob->d), &blob->d_len) != 0 ||
        der_read_int(&p, &rem, blob->p, sizeof(blob->p), &blob->p_len) != 0 ||
        der_read_int(&p, &rem, blob->q, sizeof(blob->q), &blob->q_len) != 0 ||
        der_read_int(&p, &rem, blob->dp, sizeof(blob->dp), &blob->dp_len) != 0 ||
        der_read_int(&p, &rem, blob->dq, sizeof(blob->dq), &blob->dq_len) != 0 ||
        der_read_int(&p, &rem, blob->qinv, sizeof(blob->qinv), &blob->qinv_len) != 0)
        return -1;

    blob->has_private = 1;
    return 0;
}

int tu_rsa_write_openssl_pem(const CryptoKey *key,
                             const char *priv_path,
                             const char *pub_path)
{
    CryptoRsaKeyBlob blob;
    uint8_t der[4096];
    size_t der_len = 0;
    char cmd[4096];
    const char *der_path;

    if (key == NULL || priv_path == NULL || pub_path == NULL)
        return -1;
    if (crypto_key_export_rsa(key, 1, &blob) != CryptoOK)
        return -1;
    if (encode_pkcs1_private(&blob, der, sizeof(der), &der_len) != 0)
        return -1;

    der_path = tu_tmp_path("rsa_bridge.der");
    if (tu_write_file(der_path, der, der_len) != 0)
        return -1;

    snprintf(cmd, sizeof(cmd),
             "openssl rsa -inform DER -in \"%s\" -out \"%s\"",
             der_path, priv_path);
    if (!tu_run(cmd))
        return -1;
    snprintf(cmd, sizeof(cmd),
             "openssl rsa -in \"%s\" -pubout -out \"%s\"",
             priv_path, pub_path);
    return tu_run(cmd) ? 0 : -1;
}

int tu_rsa_import_openssl_pem(const char *priv_path, CryptoKey **key_out)
{
    char cmd[4096];
    const char *der_path;
    uint8_t *der = NULL;
    size_t der_len = 0;
    CryptoRsaKeyBlob blob;
    int rc;

    if (priv_path == NULL || key_out == NULL)
        return -1;
    *key_out = NULL;

    der_path = tu_tmp_path("rsa_ossl_import.der");
    /* OpenSSL 3 默认 PKCS#8; -traditional 强制 PKCS#1 RSAPrivateKey */
    snprintf(cmd, sizeof(cmd),
             "openssl rsa -in \"%s\" -traditional -outform DER -out \"%s\"",
             priv_path, der_path);
    if (!tu_run(cmd))
        return -1;
    if (tu_read_file(der_path, &der, &der_len) != 0)
        return -1;
    if (decode_pkcs1_private(der, der_len, &blob) != 0) {
        free(der);
        return -1;
    }
    free(der);
    rc = crypto_key_import_rsa(&blob, key_out);
    return rc == CryptoOK ? 0 : -1;
}
