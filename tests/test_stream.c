#include "test_framework.h"
#include "test_util.h"
#include "common/cpu.h"

#include <stdlib.h>
#include <string.h>

static void fill_pattern(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        buf[i] = (uint8_t)(i * 17u + 3u);
}

TEST(stream, digest_matches_oneshot)
{
    static const size_t lens[] = {0, 1, 15, 16, 63, 64, 65, 127, 128, 200};
    static const size_t chops[] = {1, 3, 7, 16, 64};
    uint8_t data[256];
    uint8_t oneshot[64];
    uint8_t streamed[64];
    size_t oneshot_len = 0;
    size_t streamed_len = 0;
    size_t li, ci;
    CryptoDigest *ctx = NULL;

    fill_pattern(data, sizeof(data));

    for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t n = lens[li];

        CHECK_OK(crypto_digest(DigestSHA256, data, n, oneshot, sizeof(oneshot),
                               &oneshot_len));

        for (ci = 0; ci < sizeof(chops) / sizeof(chops[0]); ci++) {
            size_t off = 0;
            size_t chop = chops[ci];

            CHECK_OK(crypto_digest_init(&ctx, DigestSHA256));
            while (off < n) {
                size_t take = n - off;
                if (take > chop)
                    take = chop;
                CHECK_OK(crypto_digest_update(ctx, data + off, take));
                off += take;
            }
            CHECK_OK(crypto_digest_final(ctx, streamed, sizeof(streamed),
                                         &streamed_len));
            crypto_digest_free(ctx);
            ctx = NULL;

            CHECK_SIZE(streamed_len, oneshot_len);
            CHECK_BUF(oneshot, streamed, oneshot_len);
        }
    }
}

TEST(stream, hmac_matches_oneshot)
{
    uint8_t key[40];
    uint8_t data[300];
    uint8_t oneshot[64];
    uint8_t streamed[64];
    size_t oneshot_len = 0;
    size_t streamed_len = 0;
    CryptoHmac *ctx = NULL;
    size_t off;
    const size_t n = 300;

    memset(key, 0x0b, sizeof(key));
    fill_pattern(data, sizeof(data));

    CHECK_OK(crypto_hmac(DigestSHA256, key, sizeof(key), data, n, oneshot,
                         sizeof(oneshot), &oneshot_len));

    CHECK_OK(crypto_hmac_init(&ctx, DigestSHA256, key, sizeof(key)));
    for (off = 0; off < n; off += 13) {
        size_t take = n - off;
        if (take > 13)
            take = 13;
        CHECK_OK(crypto_hmac_update(ctx, data + off, take));
    }
    CHECK_OK(crypto_hmac_final(ctx, streamed, sizeof(streamed), &streamed_len));
    crypto_hmac_free(ctx);

    CHECK_SIZE(streamed_len, oneshot_len);
    CHECK_BUF(oneshot, streamed, oneshot_len);
}

static int stream_cipher_roundtrip(SymmetricAlgorithm algo, CipherMode mode,
                                   PaddingMode padding, const uint8_t *key,
                                   size_t key_len, const uint8_t *iv,
                                   size_t iv_len, const uint8_t *aad,
                                   size_t aad_len, const uint8_t *plain,
                                   size_t plain_len, size_t chop)
{
    CipherParams params;
    CryptoCipher *ctx = NULL;
    uint8_t oneshot_ct[2048];
    uint8_t stream_ct[2048];
    uint8_t stream_pt[2048];
    uint8_t tag1[16];
    uint8_t tag2[16];
    size_t oneshot_len = 0;
    size_t tag1_len = 0;
    size_t tag2_len = 0;
    size_t total = 0;
    size_t written = 0;
    size_t off;
    int rc;

    crypto_cipher_params_init(&params);
    params.mode = mode;
    params.padding = padding;
    params.iv = iv;
    params.iv_len = iv_len;
    params.aad = aad;
    params.aad_len = aad_len;

    rc = crypto_cipher_encrypt(algo, &params, key, key_len, plain, plain_len,
                               oneshot_ct, sizeof(oneshot_ct), &oneshot_len,
                               tag1, sizeof(tag1), &tag1_len);
    if (rc != CryptoOK)
        return rc;

    rc = crypto_cipher_init(&ctx, algo, &params, key, key_len, 1);
    if (rc != CryptoOK)
        return rc;

    total = 0;
    for (off = 0; off < plain_len; off += chop) {
        size_t take = plain_len - off;
        if (take > chop)
            take = chop;
        rc = crypto_cipher_update(ctx, plain + off, take, stream_ct + total,
                                  sizeof(stream_ct) - total, &written);
        if (rc != CryptoOK) {
            crypto_cipher_free(ctx);
            return rc;
        }
        total += written;
    }
    rc = crypto_cipher_final(ctx, stream_ct + total, sizeof(stream_ct) - total,
                             &written, tag2, sizeof(tag2), &tag2_len);
    crypto_cipher_free(ctx);
    ctx = NULL;
    if (rc != CryptoOK)
        return rc;
    total += written;

    if (total != oneshot_len)
        return CryptoErrInternal;
    if (memcmp(oneshot_ct, stream_ct, oneshot_len) != 0)
        return CryptoErrInternal;
    if (mode == CipherModeGCM) {
        if (tag1_len != tag2_len || memcmp(tag1, tag2, tag1_len) != 0)
            return CryptoErrInternal;
    }

    /* 流式解密 */
    rc = crypto_cipher_init(&ctx, algo, &params, key, key_len, 0);
    if (rc != CryptoOK)
        return rc;
    total = 0;
    for (off = 0; off < oneshot_len; off += chop) {
        size_t take = oneshot_len - off;
        if (take > chop)
            take = chop;
        rc = crypto_cipher_update(ctx, stream_ct + off, take, stream_pt + total,
                                  sizeof(stream_pt) - total, &written);
        if (rc != CryptoOK) {
            crypto_cipher_free(ctx);
            return rc;
        }
        total += written;
    }
    rc = crypto_cipher_final(ctx, stream_pt + total, sizeof(stream_pt) - total,
                             &written, tag2, tag2_len, NULL);
    crypto_cipher_free(ctx);
    if (rc != CryptoOK)
        return rc;
    total += written;

    if (total != plain_len)
        return CryptoErrInternal;
    if (plain_len > 0 && memcmp(plain, stream_pt, plain_len) != 0)
        return CryptoErrInternal;
    return CryptoOK;
}

TEST(stream, cipher_ecb_cbc_ctr_gcm)
{
    uint8_t key[32];
    uint8_t iv[16];
    uint8_t nonce[12];
    uint8_t aad[40];
    uint8_t plain[500];
    static const size_t lens[] = {0, 1, 15, 16, 17, 31, 32, 100, 500};
    static const size_t chops[] = {1, 5, 16, 17, 64};
    size_t li, ci;

    fill_pattern(key, sizeof(key));
    fill_pattern(iv, sizeof(iv));
    fill_pattern(nonce, sizeof(nonce));
    fill_pattern(aad, sizeof(aad));
    fill_pattern(plain, sizeof(plain));

    for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t n = lens[li];

        for (ci = 0; ci < sizeof(chops) / sizeof(chops[0]); ci++) {
            size_t chop = chops[ci];

            CHECK_OK(stream_cipher_roundtrip(SymmetricAES128, CipherModeECB,
                                             PaddingPKCS7, key, 16, NULL, 0,
                                             NULL, 0, plain, n, chop));
            CHECK_OK(stream_cipher_roundtrip(SymmetricAES128, CipherModeCBC,
                                             PaddingPKCS7, key, 16, iv, 16,
                                             NULL, 0, plain, n, chop));
            CHECK_OK(stream_cipher_roundtrip(SymmetricAES128, CipherModeCTR,
                                             PaddingNone, key, 16, iv, 16,
                                             NULL, 0, plain, n, chop));
            CHECK_OK(stream_cipher_roundtrip(SymmetricAES128, CipherModeGCM,
                                             PaddingNone, key, 16, nonce, 12,
                                             aad, 20, plain, n, chop));
            CHECK_OK(stream_cipher_roundtrip(SymmetricSM4, CipherModeCBC,
                                             PaddingPKCS7, key, 16, iv, 16,
                                             NULL, 0, plain, n, chop));
        }
    }
}

TEST(stream, gcm_update_aad_split)
{
    CipherParams params;
    CryptoCipher *ctx = NULL;
    uint8_t key[16];
    uint8_t nonce[12];
    uint8_t aad[32];
    uint8_t plain[64];
    uint8_t ct1[64];
    uint8_t ct2[64];
    uint8_t tag1[16];
    uint8_t tag2[16];
    uint8_t pt[64];
    size_t ct1_len = 0, ct2_len = 0, tag1_len = 0, tag2_len = 0;
    size_t written = 0, total = 0;

    fill_pattern(key, sizeof(key));
    fill_pattern(nonce, sizeof(nonce));
    fill_pattern(aad, sizeof(aad));
    fill_pattern(plain, sizeof(plain));

    crypto_cipher_params_init(&params);
    params.mode = CipherModeGCM;
    params.padding = PaddingNone;
    params.iv = nonce;
    params.iv_len = sizeof(nonce);
    params.aad = aad;
    params.aad_len = sizeof(aad);

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16, plain,
                                   sizeof(plain), ct1, sizeof(ct1), &ct1_len,
                                   tag1, sizeof(tag1), &tag1_len));

    /* AAD 全部经 update_aad 分两段传入 */
    params.aad = NULL;
    params.aad_len = 0;
    CHECK_OK(crypto_cipher_init(&ctx, SymmetricAES128, &params, key, 16, 1));
    CHECK_OK(crypto_cipher_update_aad(ctx, aad, 10));
    CHECK_OK(crypto_cipher_update_aad(ctx, aad + 10, sizeof(aad) - 10));
    CHECK_OK(crypto_cipher_update(ctx, plain, sizeof(plain), ct2, sizeof(ct2),
                                  &ct2_len));
    CHECK_OK(crypto_cipher_final(ctx, NULL, 0, &written, tag2, sizeof(tag2),
                                 &tag2_len));
    crypto_cipher_free(ctx);
    ctx = NULL;

    CHECK_SIZE(ct1_len, ct2_len);
    CHECK_BUF(ct1, ct2, ct1_len);
    CHECK_SIZE(tag1_len, tag2_len);
    CHECK_BUF(tag1, tag2, tag1_len);

    /* 解密：init AAD + update_aad 混合 */
    params.aad = aad;
    params.aad_len = 8;
    CHECK_OK(crypto_cipher_init(&ctx, SymmetricAES128, &params, key, 16, 0));
    CHECK_OK(crypto_cipher_update_aad(ctx, aad + 8, sizeof(aad) - 8));
    CHECK_OK(crypto_cipher_update(ctx, ct2, ct2_len, pt, sizeof(pt), &total));
    CHECK_OK(crypto_cipher_final(ctx, NULL, 0, &written, tag2, tag2_len, NULL));
    crypto_cipher_free(ctx);

    CHECK_SIZE(total, sizeof(plain));
    CHECK_BUF(plain, pt, sizeof(plain));
}

TEST(stream, gcm_auth_fail)
{
    CipherParams params;
    CryptoCipher *ctx = NULL;
    uint8_t key[16];
    uint8_t nonce[12];
    uint8_t plain[32];
    uint8_t ct[32];
    uint8_t tag[16];
    uint8_t out[32];
    size_t ct_len = 0, tag_len = 0, written = 0;

    fill_pattern(key, sizeof(key));
    fill_pattern(nonce, sizeof(nonce));
    fill_pattern(plain, sizeof(plain));

    crypto_cipher_params_init(&params);
    params.mode = CipherModeGCM;
    params.padding = PaddingNone;
    params.iv = nonce;
    params.iv_len = sizeof(nonce);

    CHECK_OK(crypto_cipher_encrypt(SymmetricAES128, &params, key, 16, plain,
                                   sizeof(plain), ct, sizeof(ct), &ct_len, tag,
                                   sizeof(tag), &tag_len));

    tag[0] ^= 0x01;
    CHECK_OK(crypto_cipher_init(&ctx, SymmetricAES128, &params, key, 16, 0));
    CHECK_OK(crypto_cipher_update(ctx, ct, ct_len, out, sizeof(out), &written));
    CHECK_ERR(crypto_cipher_final(ctx, NULL, 0, &written, tag, tag_len, NULL),
              CryptoErrAuth);
    crypto_cipher_free(ctx);
}

TEST(stream, gcm_large_hw_soft)
{
    static const size_t lens[] = { 256u, 512u, 768u, 1024u, 4096u, 65536u,
                                   8192u + 17u };
    static const SymmetricAlgorithm algos[] = { SymmetricAES128,
                                                SymmetricAES192,
                                                SymmetricAES256 };
    uint8_t key[32], nonce[12], aad[32];
    size_t ai, li;

    fill_pattern(key, sizeof(key));
    fill_pattern(nonce, sizeof(nonce));
    fill_pattern(aad, sizeof(aad));

    for (ai = 0; ai < sizeof(algos) / sizeof(algos[0]); ai++) {
        size_t key_len = (algos[ai] == SymmetricAES256) ? 32u
                         : (algos[ai] == SymmetricAES192) ? 24u
                                                          : 16u;

        for (li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            size_t n = lens[li];
            uint8_t *plain = (uint8_t *)malloc(n);
            uint8_t *ct_soft = (uint8_t *)malloc(n);
            uint8_t *ct_hw = (uint8_t *)malloc(n);
            uint8_t *rec = (uint8_t *)malloc(n);
            uint8_t tag_soft[16], tag_hw[16];
            CipherParams params;
            CryptoCipher *ctx;
            size_t off, written, total, tag_len;
            int rc;

            CHECK(plain && ct_soft && ct_hw && rec);
            fill_pattern(plain, n);

            crypto_cipher_params_init(&params);
            params.mode = CipherModeGCM;
            params.padding = PaddingNone;
            params.iv = nonce;
            params.iv_len = sizeof(nonce);

            /* 软实现：一次性 AAD + 一次性 update */
            cl_cpu_features_override(1, 0);
            CHECK_OK(crypto_cipher_init(&ctx, algos[ai], &params, key, key_len,
                                        1));
            CHECK_OK(crypto_cipher_update_aad(ctx, aad, sizeof(aad)));
            CHECK_OK(crypto_cipher_update(ctx, plain, n, ct_soft, n, &written));
            CHECK_SIZE(written, n);
            tag_len = sizeof(tag_soft);
            CHECK_OK(crypto_cipher_final(ctx, NULL, 0, &written, tag_soft,
                                         tag_len, &tag_len));
            crypto_cipher_free(ctx);
            cl_cpu_features_override(0, 0);

            /* HW：故意切成 333B 片段，覆盖跨窗 prev 与尾部小步 */
            CHECK_OK(crypto_cipher_init(&ctx, algos[ai], &params, key, key_len,
                                        1));
            CHECK_OK(crypto_cipher_update_aad(ctx, aad, sizeof(aad)));
            total = 0;
            off = 0;
            while (off < n) {
                size_t take = n - off;
                /* 奇数下标用 333B 分片；偶数下标整段，覆盖多窗 prev 融合 */
                if ((li & 1u) != 0 && take > 333u)
                    take = 333u;
                rc = crypto_cipher_update(ctx, plain + off, take,
                                          ct_hw + off, n - off, &written);
                CHECK_OK(rc);
                CHECK_SIZE(written, take);
                total += written;
                off += take;
            }
            CHECK_SIZE(total, n);
            tag_len = sizeof(tag_hw);
            CHECK_OK(crypto_cipher_final(ctx, NULL, 0, &written, tag_hw,
                                         tag_len, &tag_len));
            crypto_cipher_free(ctx);

            CHECK_BUF(ct_soft, ct_hw, n);
            CHECK_BUF(tag_soft, tag_hw, 16);

            /* HW 解密并验签 */
            CHECK_OK(crypto_cipher_init(&ctx, algos[ai], &params, key, key_len,
                                        0));
            CHECK_OK(crypto_cipher_update_aad(ctx, aad, sizeof(aad)));
            CHECK_OK(crypto_cipher_update(ctx, ct_hw, n, rec, n, &written));
            CHECK_SIZE(written, n);
            CHECK_OK(crypto_cipher_final(ctx, NULL, 0, &written, tag_hw, 16,
                                         NULL));
            crypto_cipher_free(ctx);
            CHECK_BUF(plain, rec, n);

            free(plain);
            free(ct_soft);
            free(ct_hw);
            free(rec);
        }
    }
    cl_cpu_features_override(0, 0);
}

TEST(stream, free_without_final)
{
    CryptoDigest *d = NULL;
    CryptoHmac *h = NULL;
    CryptoCipher *c = NULL;
    CipherParams params;
    uint8_t key[16];
    uint8_t iv[16];

    fill_pattern(key, sizeof(key));
    fill_pattern(iv, sizeof(iv));

    CHECK_OK(crypto_digest_init(&d, DigestSHA256));
    CHECK_OK(crypto_digest_update(d, "abc", 3));
    crypto_digest_free(d);

    CHECK_OK(crypto_hmac_init(&h, DigestSHA256, "k", 1));
    CHECK_OK(crypto_hmac_update(h, "abc", 3));
    crypto_hmac_free(h);

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCBC;
    params.iv = iv;
    params.iv_len = 16;
    CHECK_OK(crypto_cipher_init(&c, SymmetricAES128, &params, key, 16, 1));
    CHECK_OK(crypto_cipher_update(c, "0123456789abcdef", 16, key, 16, NULL));
    crypto_cipher_free(c);
}

/*
 * 所有加速组合与软实现对拍；同时覆盖就地加解密、任意切分和 8/32 位计数器回绕。
 * 非 12 字节 nonce 让 J0 低 32 位随机，长消息里必然遇到低字节回绕。
 */
static void cipher_run(SymmetricAlgorithm algo, CipherMode mode, size_t klen,
                       int enc, const uint8_t *in, uint8_t *out, size_t n,
                       size_t chop, uint8_t tag[16], int *rc_out)
{
    static const uint8_t key[32] = {
        0x11, 0x92, 0x33, 0xf4, 0x55, 0x76, 0x97, 0x18, 0x29, 0xaa, 0xbb,
        0xcc, 0xed, 0x0e, 0x1f, 0x20, 0x31, 0x42, 0x53, 0x64, 0x75, 0x86,
        0x97, 0xa8, 0xb9, 0xca, 0xdb, 0xec, 0xfd, 0x0e, 0x1d, 0x2c};
    static const uint8_t iv[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                   0xff, 0xff, 0xff, 0x35};
    CipherParams p;
    CryptoCipher *ctx = NULL;
    size_t off = 0, w = 0, tl = 0;
    int rc;

    crypto_cipher_params_init(&p);
    p.mode = mode;
    p.padding = PaddingNone;
    if (mode != CipherModeECB) {
        p.iv = iv;
        p.iv_len = 16;
    }
    rc = crypto_cipher_init(&ctx, algo, &p, key, klen, enc);
    if (rc == CryptoOK && mode == CipherModeGCM)
        rc = crypto_cipher_update_aad(ctx, key, 21);
    while (rc == CryptoOK && off < n) {
        size_t take = n - off < chop ? n - off : chop;
        rc = crypto_cipher_update(ctx, in + off, take, out + off, n - off, &w);
        off += take;
    }
    if (rc == CryptoOK)
        rc = crypto_cipher_final(ctx, out, n, &w,
                                 mode == CipherModeGCM ? tag : NULL,
                                 mode == CipherModeGCM ? 16 : 0, &tl);
    crypto_cipher_free(ctx);
    *rc_out = rc;
}

TEST(stream, cipher_all_paths_inplace)
{
    static const struct {
        SymmetricAlgorithm algo;
        size_t klen;
    } algos[] = {{SymmetricAES128, 16},
                 {SymmetricAES192, 24},
                 {SymmetricAES256, 32},
                 {SymmetricSM4, 16}};
    static const CipherMode modes[] = {CipherModeECB, CipherModeCBC,
                                       CipherModeCTR, CipherModeGCM};
    static const size_t lens[] = {16,  64,   112,  128,  240,  256,  272,
                                  384, 512,  528,  640,  768,  1024, 1040,
                                  1536, 2048, 4096, 4720, 9216};
    const uint32_t native = cl_cpu_features_native();
    const uint32_t masks[] = {
        native,
        native & ~(uint32_t)CL_CPU_VPCLMUL,
        native & ~(uint32_t)(CL_CPU_VAES | CL_CPU_AVX512 | CL_CPU_AVX512BW),
        native & ~(uint32_t)(CL_CPU_PCLMUL | CL_CPU_ARM_PMULL),
        native & ~(uint32_t)(CL_CPU_GFNI | CL_CPU_ARM_SHA3 | CL_CPU_ARM_SM4),
        native & ~(uint32_t)(CL_CPU_AESNI | CL_CPU_VAES | CL_CPU_ARM_AES)};
    uint8_t *pt = (uint8_t *)malloc(9216);
    uint8_t *ref = (uint8_t *)malloc(9216);
    uint8_t *buf = (uint8_t *)malloc(9217);
    size_t a, m, l, k;
    char where[128];
    int bad = 0;

    CHECK(pt != NULL && ref != NULL && buf != NULL);
    fill_pattern(pt, 9216);
    for (a = 0; a < 4 && !bad; a++)
        for (m = 0; m < 4 && !bad; m++)
            for (l = 0; l < sizeof(lens) / sizeof(lens[0]) && !bad; l++) {
                size_t n = lens[l];
                uint8_t rtag[16] = {0}, tag[16] = {0};
                int rc;

                cl_cpu_features_override(1, 0);
                cipher_run(algos[a].algo, modes[m], algos[a].klen, 1, pt, ref,
                           n, n, rtag, &rc);
                bad = rc != CryptoOK;
                for (k = 0; k < sizeof(masks) / sizeof(masks[0]) && !bad; k++) {
                    /* 流模式再加一组不对齐切分 */
                    size_t chops[3];
                    size_t c;
                    int stream = modes[m] == CipherModeCTR ||
                                 modes[m] == CipherModeGCM;

                    chops[0] = n;
                    chops[1] = 1360;
                    chops[2] = stream ? 333 : 48;
                    cl_cpu_features_override(1, masks[k]);
                    for (c = 0; c < 3 && !bad; c++) {
                        uint8_t *b = buf + (c & 1u);

                        memcpy(b, pt, n);
                        cipher_run(algos[a].algo, modes[m], algos[a].klen, 1, b,
                                   b, n, chops[c], tag, &rc);
                        bad = rc != CryptoOK || memcmp(b, ref, n) != 0 ||
                              memcmp(tag, rtag, 16) != 0;
                        if (!bad) {
                            cipher_run(algos[a].algo, modes[m], algos[a].klen,
                                       0, b, b, n, chops[c], tag, &rc);
                            bad = rc != CryptoOK || memcmp(b, pt, n) != 0;
                            if (bad)
                                rc = 1000 + rc;
                        }
                        if (bad)
                            snprintf(where, sizeof(where),
                                     "algo=%d mode=%d n=%d mask#%d chop=%d "
                                     "rc=%d(>900=解密)",
                                     (int)a, (int)m, (int)n, (int)k,
                                     (int)chops[c], rc);
                    }
                }
            }
    cl_cpu_features_override(0, 0);
    free(pt);
    free(ref);
    free(buf);
    CHECK_MSG(!bad, where);
}