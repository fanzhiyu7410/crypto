/*
 * OpenSSL 固定块大小 × 最短墙钟时间基准（与 bench_hw 同口径）。
 * 用法: bench_openssl [bulk_bytes] [min_sec]
 * 默认: 64 MiB 块，至少跑满 3 秒（对齐 openssl speed -elapsed -seconds）。
 * 非对称：与 bench_hw 同口径，按 min_sec 墙钟循环（避免短 burst 睿频偏差）。
 *
 * 旧口径「固定 rounds」在 AES-HW 上往往只有 0.1–0.2s，睿频/调度会把吞吐打出数倍抖动。
 */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
static double now_sec(void)
{
    static LARGE_INTEGER freq;
    LARGE_INTEGER t;
    if (freq.QuadPart == 0)
        QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart / (double)freq.QuadPart;
}
#else
#include <time.h>
static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
#endif

/* 防止优化掉对 out 的写入 */
static volatile uint64_t g_sink;

static void print_mibs(const char *name, uint64_t bytes, double sec, int iters)
{
    double mibs = (double)bytes / (1024.0 * 1024.0) / sec;
    printf("  %-28s %8.3fs  %10.1f MiB/s  (iters=%d)\n", name, sec, mibs,
           iters);
}

static void print_ops(const char *name, int ops, double sec)
{
    printf("  %-28s %8.3fs  %10.1f ops/s  (ops=%d)\n", name, sec,
           (double)ops / sec, ops);
}

static void fill_pattern(uint8_t *buf, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        buf[i] = (uint8_t)(i * 131u + 17u);
}

/* 签名：md==NULL 表示 Ed25519 等纯 EdDSA；need_sm2_id 时设置默认用户 ID */
static int digest_sign(EVP_PKEY *pkey, const EVP_MD *md, int need_sm2_id,
                       const uint8_t *msg, size_t msg_len, uint8_t *sig,
                       size_t *sig_len)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    size_t len = *sig_len;
    int ok = 0;

    if (ctx == NULL)
        return -1;
    if (EVP_DigestSignInit(ctx, &pctx, md, NULL, pkey) != 1)
        goto done;
    if (need_sm2_id && pctx != NULL) {
        static const char sm2_id[] = "1234567812345678";
        if (EVP_PKEY_CTX_set1_id(pctx, sm2_id, (int)strlen(sm2_id)) != 1)
            goto done;
    }
    if (EVP_DigestSign(ctx, sig, &len, msg, msg_len) != 1)
        goto done;
    *sig_len = len;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int digest_verify(EVP_PKEY *pkey, const EVP_MD *md, int need_sm2_id,
                         const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                         size_t sig_len)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    int ok = 0;

    if (ctx == NULL)
        return -1;
    if (EVP_DigestVerifyInit(ctx, &pctx, md, NULL, pkey) != 1)
        goto done;
    if (need_sm2_id && pctx != NULL) {
        static const char sm2_id[] = "1234567812345678";
        if (EVP_PKEY_CTX_set1_id(pctx, sm2_id, (int)strlen(sm2_id)) != 1)
            goto done;
    }
    if (EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) != 1)
        goto done;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int derive_once(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t *out, size_t *out_len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv, NULL);
    size_t len = *out_len;
    int ok = 0;

    if (ctx == NULL)
        return -1;
    if (EVP_PKEY_derive_init(ctx) != 1)
        goto done;
    if (EVP_PKEY_derive_set_peer(ctx, peer) != 1)
        goto done;
    if (EVP_PKEY_derive(ctx, out, &len) != 1)
        goto done;
    *out_len = len;
    ok = 1;
done:
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

static void bench_sign_verify(const char *title, EVP_PKEY *pkey, const EVP_MD *md,
                              int need_sm2_id, double min_sec, double keygen_sec)
{
    uint8_t msg[32];
    uint8_t sig[512];
    size_t sig_len = sizeof(sig);
    int ops;
    double t0, t1;

    fill_pattern(msg, sizeof(msg));
    printf("\n[%s]\n", title);
    print_ops("keygen", 1, keygen_sec);

    if (digest_sign(pkey, md, need_sm2_id, msg, sizeof(msg), sig, &sig_len) !=
        0) {
        fprintf(stderr, "openssl %s sign warmup failed\n", title);
        ERR_print_errors_fp(stderr);
        return;
    }

    ops = 0;
    t0 = now_sec();
    do {
        sig_len = sizeof(sig);
        if (digest_sign(pkey, md, need_sm2_id, msg, sizeof(msg), sig,
                        &sig_len) != 0) {
            fprintf(stderr, "openssl %s sign failed\n", title);
            return;
        }
        g_sink ^= sig[0] ^ sig[sig_len - 1];
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops("sign", ops, t1 - t0);

    ops = 0;
    t0 = now_sec();
    do {
        if (digest_verify(pkey, md, need_sm2_id, msg, sizeof(msg), sig,
                          sig_len) != 0) {
            fprintf(stderr, "openssl %s verify failed\n", title);
            return;
        }
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops("verify", ops, t1 - t0);
}

static void bench_agree_pair(const char *title, const char *alg_name,
                             double min_sec)
{
    EVP_PKEY *a = NULL, *b = NULL;
    uint8_t s1[66], s2[66];
    size_t n1 = sizeof(s1), n2 = sizeof(s2);
    int ops;
    double t0, t1;

    printf("\n[%s]\n", title);
    a = EVP_PKEY_Q_keygen(NULL, NULL, alg_name);
    b = EVP_PKEY_Q_keygen(NULL, NULL, alg_name);
    if (a == NULL || b == NULL) {
        fprintf(stderr, "openssl %s keygen failed\n", title);
        ERR_print_errors_fp(stderr);
        goto done;
    }

    n1 = sizeof(s1);
    if (derive_once(a, b, s1, &n1) != 0) {
        fprintf(stderr, "openssl %s derive warmup failed\n", title);
        ERR_print_errors_fp(stderr);
        goto done;
    }

    ops = 0;
    t0 = now_sec();
    do {
        n1 = sizeof(s1);
        n2 = sizeof(s2);
        if (derive_once(a, b, s1, &n1) != 0 || derive_once(b, a, s2, &n2) != 0) {
            fprintf(stderr, "openssl %s derive failed\n", title);
            goto done;
        }
        g_sink ^= s1[0] ^ s2[0];
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops("agree (pair)", ops, t1 - t0);

done:
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
}

static void bench_ecdh_named(const char *title, const char *curve,
                             const char *curve_alt, double min_sec)
{
    EVP_PKEY *a = NULL, *b = NULL;
    uint8_t s1[96], s2[96];
    size_t n1, n2;
    int ops;
    double t0, t1;

    printf("\n[%s]\n", title);
    a = EVP_EC_gen(curve);
    b = EVP_EC_gen(curve);
    if ((a == NULL || b == NULL) && curve_alt != NULL) {
        EVP_PKEY_free(a);
        EVP_PKEY_free(b);
        a = EVP_EC_gen(curve_alt);
        b = EVP_EC_gen(curve_alt);
    }
    if (a == NULL || b == NULL) {
        fprintf(stderr, "openssl %s keygen failed\n", title);
        ERR_print_errors_fp(stderr);
        goto done;
    }

    n1 = sizeof(s1);
    if (derive_once(a, b, s1, &n1) != 0) {
        fprintf(stderr, "openssl %s derive warmup failed\n", title);
        ERR_print_errors_fp(stderr);
        goto done;
    }

    ops = 0;
    t0 = now_sec();
    do {
        n1 = sizeof(s1);
        n2 = sizeof(s2);
        if (derive_once(a, b, s1, &n1) != 0 || derive_once(b, a, s2, &n2) != 0) {
            fprintf(stderr, "openssl %s derive failed\n", title);
            goto done;
        }
        g_sink ^= s1[0] ^ s2[0];
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops("agree (pair)", ops, t1 - t0);

done:
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
}

static void run_asymmetric(double min_sec)
{
    EVP_PKEY *pkey;
    double t0, t1;
    const EVP_MD *sm3;

    printf("\n== Asymmetric ==\n");
    printf("  (asym also uses min_sec=%.1f wall; avoid short-burst turbo bias)\n",
           min_sec);

    /* RSA-2048 PKCS1v15（DigestSign 默认 PKCS1） */
    t0 = now_sec();
    pkey = EVP_RSA_gen(2048);
    t1 = now_sec();
    if (pkey == NULL) {
        fprintf(stderr, "openssl RSA-2048 keygen failed\n");
        ERR_print_errors_fp(stderr);
    } else {
        bench_sign_verify("RSA-2048 PKCS1v15", pkey, EVP_sha256(), 0, min_sec,
                          t1 - t0);
        EVP_PKEY_free(pkey);
    }

    /* RSA-3072 PKCS1v15 */
    t0 = now_sec();
    pkey = EVP_RSA_gen(3072);
    t1 = now_sec();
    if (pkey == NULL) {
        fprintf(stderr, "openssl RSA-3072 keygen failed\n");
        ERR_print_errors_fp(stderr);
    } else {
        bench_sign_verify("RSA-3072 PKCS1v15", pkey, EVP_sha256(), 0, min_sec,
                          t1 - t0);
        EVP_PKEY_free(pkey);
    }

    /* RSA-4096 PKCS1v15 */
    t0 = now_sec();
    pkey = EVP_RSA_gen(4096);
    t1 = now_sec();
    if (pkey == NULL) {
        fprintf(stderr, "openssl RSA-4096 keygen failed\n");
        ERR_print_errors_fp(stderr);
    } else {
        bench_sign_verify("RSA-4096 PKCS1v15", pkey, EVP_sha256(), 0, min_sec,
                          t1 - t0);
        EVP_PKEY_free(pkey);
    }

    /* ECDSA P-256 */
    t0 = now_sec();
    pkey = EVP_EC_gen("P-256");
    if (pkey == NULL)
        pkey = EVP_EC_gen("prime256v1");
    t1 = now_sec();
    if (pkey == NULL) {
        fprintf(stderr, "openssl ECDSA P-256 keygen failed\n");
        ERR_print_errors_fp(stderr);
    } else {
        bench_sign_verify("ECDSA P-256", pkey, EVP_sha256(), 0, min_sec,
                          t1 - t0);
        EVP_PKEY_free(pkey);
    }

    /* ECDSA P-384 */
    t0 = now_sec();
    pkey = EVP_EC_gen("P-384");
    if (pkey == NULL)
        pkey = EVP_EC_gen("secp384r1");
    t1 = now_sec();
    if (pkey == NULL) {
        fprintf(stderr, "openssl ECDSA P-384 keygen failed\n");
        ERR_print_errors_fp(stderr);
    } else {
        bench_sign_verify("ECDSA P-384", pkey, EVP_sha384(), 0, min_sec,
                          t1 - t0);
        EVP_PKEY_free(pkey);
    }

    /* SM2 + SM3 */
    sm3 = EVP_MD_fetch(NULL, "SM3", NULL);
    t0 = now_sec();
    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "SM2");
    t1 = now_sec();
    if (pkey == NULL || sm3 == NULL) {
        printf("\n[SM2 sign]\n");
        printf("  %-28s %s\n", "OpenSSL", "SM2/SM3 unavailable");
        ERR_print_errors_fp(stderr);
    } else {
        bench_sign_verify("SM2 sign", pkey, sm3, 1, min_sec, t1 - t0);
    }
    EVP_PKEY_free(pkey);
    if (sm3 != NULL)
        EVP_MD_free((EVP_MD *)sm3);

    /* Ed25519 */
    t0 = now_sec();
    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    t1 = now_sec();
    if (pkey == NULL) {
        fprintf(stderr, "openssl Ed25519 keygen failed\n");
        ERR_print_errors_fp(stderr);
    } else {
        bench_sign_verify("Ed25519", pkey, NULL, 0, min_sec, t1 - t0);
        EVP_PKEY_free(pkey);
    }

    bench_ecdh_named("ECDH P-256", "P-256", "prime256v1", min_sec);
    bench_ecdh_named("ECDH P-384", "P-384", "secp384r1", min_sec);
    bench_agree_pair("X25519", "X25519", min_sec);

    /* 上游 OpenSSL 无 GM/T KAP 一键 API，与 cryptolib SM2 exchange 不对齐 */
    printf("\n[SM2 key exchange KAP]\n");
    printf("  %-28s %s\n", "OpenSSL", "unavailable (no KAP API)");
}

static int digest_once(const EVP_MD *md, const uint8_t *data, size_t len,
                       uint8_t *out)
{
    unsigned int out_len = 0;
    return EVP_Digest(data, len, out, &out_len, md, NULL) == 1 ? 0 : -1;
}

static int bench_digest(const EVP_MD *md, const uint8_t *data, size_t len,
                        double min_sec, double *out_sec, uint64_t *out_bytes,
                        int *out_iters)
{
    uint8_t out[64];
    int iters = 0;
    double t0, t1;
    uint64_t nbytes = 0;

    if (digest_once(md, data, len, out) != 0)
        return -1;
    t0 = now_sec();
    do {
        if (digest_once(md, data, len, out) != 0)
            return -1;
        g_sink ^= out[0] ^ out[31];
        nbytes += (uint64_t)len;
        iters++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    *out_sec = t1 - t0;
    *out_bytes = nbytes;
    *out_iters = iters;
    return 0;
}

static int bench_hmac_sha256(const uint8_t *data, size_t len, double min_sec,
                             double *out_sec, uint64_t *out_bytes,
                             int *out_iters)
{
    uint8_t key[32];
    uint8_t out[32];
    unsigned int out_len = 0;
    int iters = 0;
    double t0, t1;
    uint64_t nbytes = 0;

    memset(key, 0x0b, sizeof(key));
    if (HMAC(EVP_sha256(), key, (int)sizeof(key), data, len, out, &out_len) ==
        NULL)
        return -1;
    t0 = now_sec();
    do {
        if (HMAC(EVP_sha256(), key, (int)sizeof(key), data, len, out,
                 &out_len) == NULL)
            return -1;
        g_sink ^= out[0] ^ out[31];
        nbytes += (uint64_t)len;
        iters++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    *out_sec = t1 - t0;
    *out_bytes = nbytes;
    *out_iters = iters;
    return 0;
}

/*
 * 密钥只设一次；计时圈内连续 EncryptUpdate，直到墙钟 >= min_sec。
 * ECB/CTR/GCM 关 PKCS；CBC 默认 PKCS7。每次 Update 校验 outl==len。
 */
static int bench_cipher(const char *name, const EVP_CIPHER *cipher, int is_aead,
                        int no_pad, const uint8_t *data, size_t len,
                        uint8_t *out, double min_sec, double *out_sec,
                        uint64_t *out_bytes, int *out_iters)
{
    uint8_t key[32];
    uint8_t iv[16];
    uint8_t nonce[12];
    uint8_t aad[16];
    uint8_t tag[16];
    int outl = 0, tmplen = 0, iters = 0;
    double t0, t1;
    uint64_t nbytes = 0;
    EVP_CIPHER_CTX *ctx;
    const uint8_t *ivp = is_aead ? nonce : iv;
    int iv_len = is_aead ? 12 : 16;
    int inl;

    if (len > (size_t)0x7fffffff) {
        fprintf(stderr, "openssl bench %s: bulk too large for EVP int\n", name);
        return -1;
    }
    inl = (int)len;

    memset(key, 0x5a, sizeof(key));
    memset(iv, 0x3c, sizeof(iv));
    memset(nonce, 0x7e, sizeof(nonce));
    memset(aad, 0xa5, sizeof(aad));

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1;

    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
        goto fail;
    if (is_aead &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) != 1)
        goto fail;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, ivp) != 1)
        goto fail;
    if (no_pad && EVP_CIPHER_CTX_set_padding(ctx, 0) != 1)
        goto fail;
    if (is_aead) {
        if (EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad)) != 1)
            goto fail;
    }

    if (EVP_EncryptUpdate(ctx, out, &outl, data, inl) != 1)
        goto fail;
    if (outl != inl) {
        fprintf(stderr, "openssl bench %s warmup short write %d/%d\n", name,
                outl, inl);
        goto fail;
    }

    t0 = now_sec();
    do {
        if (EVP_EncryptUpdate(ctx, out, &outl, data, inl) != 1)
            goto fail;
        if (outl != inl) {
            fprintf(stderr, "openssl bench %s short write %d/%d\n", name, outl,
                    inl);
            goto fail;
        }
        g_sink ^= (uint64_t)out[0] ^ (uint64_t)out[len - 1] ^ (uint64_t)outl;
        nbytes += (uint64_t)len;
        iters++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);

    if (EVP_EncryptFinal_ex(ctx, out + outl, &tmplen) != 1)
        goto fail;
    if (is_aead &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1)
        goto fail;

    EVP_CIPHER_CTX_free(ctx);
    *out_sec = t1 - t0;
    *out_bytes = nbytes;
    *out_iters = iters;
    return 0;

fail:
    fprintf(stderr, "openssl bench %s failed\n", name);
    EVP_CIPHER_CTX_free(ctx);
    return -1;
}

static void run_digest(const char *title, const EVP_MD *md, const uint8_t *data,
                       size_t len, double min_sec)
{
    double sec = 0;
    uint64_t bytes = 0;
    int iters = 0;

    printf("\n[%s]\n", title);
    if (bench_digest(md, data, len, min_sec, &sec, &bytes, &iters) == 0)
        print_mibs("OpenSSL", bytes, sec, iters);
}

static void run_cipher(const char *title, const char *name,
                       const EVP_CIPHER *cipher, int is_aead, int no_pad,
                       const uint8_t *data, size_t len, uint8_t *out,
                       double min_sec)
{
    double sec = 0;
    uint64_t bytes = 0;
    int iters = 0;

    printf("\n[%s]\n", title);
    if (bench_cipher(name, cipher, is_aead, no_pad, data, len, out, min_sec,
                     &sec, &bytes, &iters) == 0)
        print_mibs("OpenSSL", bytes, sec, iters);
}

int main(int argc, char **argv)
{
    size_t bytes = 64u * 1024u * 1024u;
    double min_sec = 3.0;
    uint8_t *data = NULL;
    uint8_t *out = NULL;
    double sec = 0;
    uint64_t nbytes = 0;
    int iters = 0;
    const EVP_MD *sm3;

    if (argc >= 2) {
        unsigned long v = strtoul(argv[1], NULL, 10);
        if (v >= 1024ul * 1024ul)
            bytes = (size_t)v;
    }
    if (argc >= 3) {
        double v = strtod(argv[2], NULL);
        if (v >= 0.5 && v <= 60.0)
            min_sec = v;
    }
    bytes &= ~(size_t)15u;

    printf("OpenSSL %s benchmark (fixed chunk x min wall time)\n",
           OpenSSL_version(OPENSSL_VERSION));
    printf("bulk=%zu MiB  min_sec=%.1f  (digest==cipher; pair with bench_hw)\n",
           bytes / (1024u * 1024u), min_sec);

    data = (uint8_t *)malloc(bytes);
    out = (uint8_t *)malloc(bytes + 64);
    if (data == NULL || out == NULL) {
        fprintf(stderr, "alloc failed\n");
        free(data);
        free(out);
        return 1;
    }
    {
        size_t i;
        for (i = 0; i < bytes; i++)
            data[i] = (uint8_t)(i * 131u + 17u);
    }

    printf("\n== Digests / MAC ==\n");
    run_digest("SHA-256", EVP_sha256(), data, bytes, min_sec);
    run_digest("SHA-512", EVP_sha512(), data, bytes, min_sec);
    run_digest("SHA-384", EVP_sha384(), data, bytes, min_sec);
    run_digest("SHA3-256", EVP_sha3_256(), data, bytes, min_sec);

    printf("\n[SM3]\n");
    sm3 = EVP_MD_fetch(NULL, "SM3", NULL);
    if (sm3 != NULL) {
        if (bench_digest(sm3, data, bytes, min_sec, &sec, &nbytes, &iters) == 0)
            print_mibs("OpenSSL", nbytes, sec, iters);
        EVP_MD_free((EVP_MD *)sm3);
    } else {
        printf("  %-28s %s\n", "OpenSSL", "SM3 unavailable");
    }

    printf("\n[HMAC-SHA256]\n");
    if (bench_hmac_sha256(data, bytes, min_sec, &sec, &nbytes, &iters) == 0)
        print_mibs("OpenSSL", nbytes, sec, iters);

    printf("\n== Symmetric ==\n");
    run_cipher("AES-128-ECB", "aes-128-ecb", EVP_aes_128_ecb(), 0, 1, data,
               bytes, out, min_sec);
    run_cipher("AES-128-CBC", "aes-128-cbc", EVP_aes_128_cbc(), 0, 0, data,
               bytes, out, min_sec);
    run_cipher("AES-128-CTR", "aes-128-ctr", EVP_aes_128_ctr(), 0, 1, data,
               bytes, out, min_sec);
    run_cipher("AES-128-GCM", "aes-128-gcm", EVP_aes_128_gcm(), 1, 1, data,
               bytes, out, min_sec);
    run_cipher("AES-192-CTR", "aes-192-ctr", EVP_aes_192_ctr(), 0, 1, data,
               bytes, out, min_sec);
    run_cipher("AES-192-GCM", "aes-192-gcm", EVP_aes_192_gcm(), 1, 1, data,
               bytes, out, min_sec);
    run_cipher("AES-256-CTR", "aes-256-ctr", EVP_aes_256_ctr(), 0, 1, data,
               bytes, out, min_sec);
    run_cipher("AES-256-GCM", "aes-256-gcm", EVP_aes_256_gcm(), 1, 1, data,
               bytes, out, min_sec);

    {
        const EVP_CIPHER *sm4_cbc = EVP_CIPHER_fetch(NULL, "SM4-CBC", NULL);
        const EVP_CIPHER *sm4_ctr = EVP_CIPHER_fetch(NULL, "SM4-CTR", NULL);
        const EVP_CIPHER *sm4_gcm = EVP_CIPHER_fetch(NULL, "SM4-GCM", NULL);
        printf("\n[SM4-CBC]\n");
        if (sm4_cbc) {
            if (bench_cipher("sm4-cbc", sm4_cbc, 0, 0, data, bytes, out, min_sec,
                             &sec, &nbytes, &iters) == 0)
                print_mibs("OpenSSL", nbytes, sec, iters);
            EVP_CIPHER_free((EVP_CIPHER *)sm4_cbc);
        } else {
            printf("  %-28s %s\n", "OpenSSL", "unavailable");
        }
        printf("\n[SM4-CTR]\n");
        if (sm4_ctr) {
            if (bench_cipher("sm4-ctr", sm4_ctr, 0, 1, data, bytes, out, min_sec,
                             &sec, &nbytes, &iters) == 0)
                print_mibs("OpenSSL", nbytes, sec, iters);
            EVP_CIPHER_free((EVP_CIPHER *)sm4_ctr);
        } else {
            printf("  %-28s %s\n", "OpenSSL", "unavailable");
        }
        printf("\n[SM4-GCM]\n");
        if (sm4_gcm) {
            if (bench_cipher("sm4-gcm", sm4_gcm, 1, 1, data, bytes, out, min_sec,
                             &sec, &nbytes, &iters) == 0)
                print_mibs("OpenSSL", nbytes, sec, iters);
            EVP_CIPHER_free((EVP_CIPHER *)sm4_gcm);
        } else {
            printf("  %-28s %s\n", "OpenSSL", "unavailable");
        }
    }

    free(data);
    free(out);

    run_asymmetric(min_sec);

    if (g_sink == 0xdeadbeefULL)
        fprintf(stderr, "sink\n");
    printf("\nDone.\n");
    return 0;
}
