/*
 * AES-GCM 与 OpenSSL EVP 互通（可选：构建时找到 OpenSSL 才编译有效用例）。
 * 对照密文与 16 字节 tag；覆盖短包与越过 VAES 256B/512B 窗的大包。
 */
#include "test_framework.h"
#include "test_util.h"

#include <stdlib.h>
#include <string.h>

#if defined(CRYPTOLIB_HAVE_OPENSSL)
#include <openssl/evp.h>

static int ossl_aes_gcm_encrypt(int aes256, const uint8_t *key, size_t key_len,
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *pt, size_t pt_len, uint8_t *ct,
                                uint8_t tag[16])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    const EVP_CIPHER *cipher =
        aes256 ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
    int outl = 0, tot = 0;
    int ok = -1;

    (void)key_len;
    if (ctx == NULL)
        return -1;
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) !=
        1)
        goto done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1)
        goto done;
    if (aad_len > 0) {
        outl = 0;
        if (EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1)
            goto done;
    }
    outl = 0;
    if (EVP_EncryptUpdate(ctx, ct, &outl, pt, (int)pt_len) != 1)
        goto done;
    tot = outl;
    outl = 0;
    if (EVP_EncryptFinal_ex(ctx, ct + tot, &outl) != 1)
        goto done;
    tot += outl;
    if ((size_t)tot != pt_len)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1)
        goto done;
    ok = 0;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int ossl_aes_gcm_decrypt(int aes256, const uint8_t *key, size_t key_len,
                                const uint8_t *iv, size_t iv_len,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ct, size_t ct_len,
                                const uint8_t tag[16], uint8_t *pt)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    const EVP_CIPHER *cipher =
        aes256 ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
    uint8_t tag_copy[16];
    int outl = 0, tot = 0;
    int ok = -1;

    (void)key_len;
    memcpy(tag_copy, tag, 16);
    if (ctx == NULL)
        return -1;
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_len, NULL) !=
        1)
        goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1)
        goto done;
    if (aad_len > 0) {
        outl = 0;
        if (EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1)
            goto done;
    }
    outl = 0;
    if (EVP_DecryptUpdate(ctx, pt, &outl, ct, (int)ct_len) != 1)
        goto done;
    tot = outl;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_copy) != 1)
        goto done;
    outl = 0;
    if (EVP_DecryptFinal_ex(ctx, pt + tot, &outl) != 1)
        goto done;
    tot += outl;
    if ((size_t)tot != ct_len)
        goto done;
    ok = 0;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
#endif /* CRYPTOLIB_HAVE_OPENSSL */

TEST(symmetric, aes_gcm_openssl_evp)
{
#if !defined(CRYPTOLIB_HAVE_OPENSSL)
    TEST_SKIP("构建时未链接 OpenSSL");
#else
    static const size_t lens[] = { 0u, 16u, 64u, 256u, 512u, 4096u, 8192u,
                                   8192u + 7u };
    static const int aes256s[] = { 0, 1 };
    size_t li, ai;
    uint8_t key[32], iv[12], aad[20];
    uint8_t empty_pt[1], empty_ct_ours[1], empty_ct_ossl[1], empty_rec[1];
    size_t i;

    for (i = 0; i < sizeof(key); i++)
        key[i] = (uint8_t)(0x10 + i);
    for (i = 0; i < sizeof(iv); i++)
        iv[i] = (uint8_t)(0xa0 + i);
    for (i = 0; i < sizeof(aad); i++)
        aad[i] = (uint8_t)(0x50 + i);

    for (ai = 0; ai < sizeof(aes256s) / sizeof(aes256s[0]); ai++) {
        int aes256 = aes256s[ai];
        size_t key_len = aes256 ? 32u : 16u;
        SymmetricAlgorithm algo =
            aes256 ? SymmetricAES256 : SymmetricAES128;

        for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            size_t n = lens[li];
            uint8_t *plain;
            uint8_t *ct_ours;
            uint8_t *ct_ossl;
            uint8_t *rec;
            uint8_t tag_ours[16], tag_ossl[16];
            size_t out_len = 0, tag_len = 0;
            CipherParams params;

            if (n == 0) {
                plain = empty_pt;
                ct_ours = empty_ct_ours;
                ct_ossl = empty_ct_ossl;
                rec = empty_rec;
            } else {
                plain = (uint8_t *)malloc(n);
                ct_ours = (uint8_t *)malloc(n);
                ct_ossl = (uint8_t *)malloc(n);
                rec = (uint8_t *)malloc(n);
                CHECK(plain && ct_ours && ct_ossl && rec);
                for (i = 0; i < n; i++)
                    plain[i] = (uint8_t)(i * 5u + (unsigned)li);
            }

            crypto_cipher_params_init(&params);
            params.mode = CipherModeGCM;
            params.padding = PaddingNone;
            params.iv = iv;
            params.iv_len = sizeof(iv);
            params.aad = aad;
            params.aad_len = sizeof(aad);

            CHECK_OK(crypto_cipher_encrypt(algo, &params, key, key_len, plain,
                                           n, ct_ours, n == 0 ? 1 : n, &out_len,
                                           tag_ours, 16, &tag_len));
            CHECK_SIZE(out_len, n);
            CHECK_SIZE(tag_len, 16);

            CHECK(ossl_aes_gcm_encrypt(aes256, key, key_len, iv, sizeof(iv),
                                       aad, sizeof(aad), plain, n, ct_ossl,
                                       tag_ossl) == 0);
            if (n > 0)
                CHECK_BUF(ct_ours, ct_ossl, n);
            CHECK_BUF(tag_ours, tag_ossl, 16);

            /* OpenSSL 密文 + tag → 本库解密 */
            CHECK_OK(crypto_cipher_decrypt(algo, &params, key, key_len, ct_ossl,
                                           n, rec, n == 0 ? 1 : n, &out_len,
                                           tag_ossl, 16));
            if (n > 0)
                CHECK_BUF(plain, rec, n);

            /* 本库密文 + tag → OpenSSL 解密 */
            CHECK(ossl_aes_gcm_decrypt(aes256, key, key_len, iv, sizeof(iv),
                                       aad, sizeof(aad), ct_ours, n, tag_ours,
                                       rec) == 0);
            if (n > 0)
                CHECK_BUF(plain, rec, n);

            if (n > 0) {
                free(plain);
                free(ct_ours);
                free(ct_ossl);
                free(rec);
            }
        }
    }
#endif
}
