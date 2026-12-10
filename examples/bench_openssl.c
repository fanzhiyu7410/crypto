/*
 * OpenSSL 固定块大小 × 固定次数基准（与 bench_hw 同口径）。
 * 用法: bench_openssl [bulk_bytes] [rounds]
 * 默认: 8 MiB × 32（digest 与 cipher 同 rounds）。
 */
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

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

static void print_mibs(const char *name, size_t bytes, int rounds, double sec)
{
    double mibs = ((double)bytes * (double)rounds) / (1024.0 * 1024.0) / sec;
    printf("  %-28s %8.3fs  %10.1f MiB/s\n", name, sec, mibs);
}

static int digest_once(const EVP_MD *md, const uint8_t *data, size_t len,
                       uint8_t *out)
{
    unsigned int out_len = 0;
    return EVP_Digest(data, len, out, &out_len, md, NULL) == 1 ? 0 : -1;
}

static double bench_digest(const EVP_MD *md, const uint8_t *data, size_t len,
                           int rounds)
{
    uint8_t out[64];
    int i;
    double t0, t1;

    if (digest_once(md, data, len, out) != 0)
        return -1.0;
    t0 = now_sec();
    for (i = 0; i < rounds; i++) {
        if (digest_once(md, data, len, out) != 0)
            return -1.0;
    }
    t1 = now_sec();
    return t1 - t0;
}

static double bench_hmac_sha256(const uint8_t *data, size_t len, int rounds)
{
    uint8_t key[32];
    uint8_t out[32];
    unsigned int out_len = 0;
    int i;
    double t0, t1;

    memset(key, 0x0b, sizeof(key));
    if (HMAC(EVP_sha256(), key, (int)sizeof(key), data, len, out, &out_len) ==
        NULL)
        return -1.0;
    t0 = now_sec();
    for (i = 0; i < rounds; i++) {
        if (HMAC(EVP_sha256(), key, (int)sizeof(key), data, len, out,
                 &out_len) == NULL)
            return -1.0;
    }
    t1 = now_sec();
    return t1 - t0;
}

static double bench_cipher(const char *name, const EVP_CIPHER *cipher,
                           int is_aead, const uint8_t *data, size_t len,
                           uint8_t *out, int rounds)
{
    uint8_t key[32];
    uint8_t iv[16];
    uint8_t nonce[12];
    uint8_t aad[16];
    uint8_t tag[16];
    int i, outl = 0, tmplen = 0;
    double t0, t1;
    EVP_CIPHER_CTX *ctx;
    size_t key_len = (size_t)EVP_CIPHER_key_length(cipher);
    const uint8_t *ivp = is_aead ? nonce : iv;
    int iv_len = is_aead ? 12 : 16;

    memset(key, 0x5a, sizeof(key));
    memset(iv, 0x3c, sizeof(iv));
    memset(nonce, 0x7e, sizeof(nonce));
    memset(aad, 0xa5, sizeof(aad));

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return -1.0;

    /* warmup */
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
        goto fail;
    if (is_aead &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) != 1)
        goto fail;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, ivp) != 1)
        goto fail;
    if (is_aead) {
        if (EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad)) != 1)
            goto fail;
    }
    if (EVP_EncryptUpdate(ctx, out, &outl, data, (int)len) != 1)
        goto fail;
    if (EVP_EncryptFinal_ex(ctx, out + outl, &tmplen) != 1)
        goto fail;
    if (is_aead &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1)
        goto fail;

    t0 = now_sec();
    for (i = 0; i < rounds; i++) {
        if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
            goto fail;
        if (is_aead &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) != 1)
            goto fail;
        if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, ivp) != 1)
            goto fail;
        if (is_aead) {
            if (EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad)) != 1)
                goto fail;
        }
        if (EVP_EncryptUpdate(ctx, out, &outl, data, (int)len) != 1)
            goto fail;
        if (EVP_EncryptFinal_ex(ctx, out + outl, &tmplen) != 1)
            goto fail;
        if (is_aead &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1)
            goto fail;
    }
    t1 = now_sec();
    EVP_CIPHER_CTX_free(ctx);
    (void)name;
    (void)key_len;
    return t1 - t0;

fail:
    fprintf(stderr, "openssl bench %s failed\n", name);
    EVP_CIPHER_CTX_free(ctx);
    return -1.0;
}

int main(int argc, char **argv)
{
    size_t bytes = 8u * 1024u * 1024u;
    int rounds = 32;
    uint8_t *data = NULL;
    uint8_t *out = NULL;
    double sec;
    const EVP_MD *sm3;

    if (argc >= 2) {
        unsigned long v = strtoul(argv[1], NULL, 10);
        if (v >= 1024ul * 1024ul)
            bytes = (size_t)v;
    }
    if (argc >= 3) {
        unsigned long v = strtoul(argv[2], NULL, 10);
        if (v >= 1ul && v <= 100000ul)
            rounds = (int)v;
    }
    bytes &= ~(size_t)15u;

    printf("OpenSSL %s benchmark (fixed size x iters)\n", OpenSSL_version(OPENSSL_VERSION));
    printf("bulk=%zu MiB  rounds=%d  (digest==cipher rounds)\n",
           bytes / (1024u * 1024u), rounds);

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
    printf("\n[SHA-256]\n");
    sec = bench_digest(EVP_sha256(), data, bytes, rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    printf("\n[SHA-512]\n");
    sec = bench_digest(EVP_sha512(), data, bytes, rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    printf("\n[SM3]\n");
    sm3 = EVP_MD_fetch(NULL, "SM3", NULL);
    if (sm3 != NULL) {
        sec = bench_digest(sm3, data, bytes, rounds);
        if (sec > 0)
            print_mibs("OpenSSL", bytes, rounds, sec);
        EVP_MD_free((EVP_MD *)sm3);
    } else {
        printf("  %-28s %s\n", "OpenSSL", "SM3 unavailable");
    }

    printf("\n[HMAC-SHA256]\n");
    sec = bench_hmac_sha256(data, bytes, rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    printf("\n== Symmetric ==\n");
    printf("\n[AES-128-ECB]\n");
    sec = bench_cipher("aes-128-ecb", EVP_aes_128_ecb(), 0, data, bytes, out,
                       rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    printf("\n[AES-128-CBC]\n");
    sec = bench_cipher("aes-128-cbc", EVP_aes_128_cbc(), 0, data, bytes, out,
                       rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    printf("\n[AES-128-CTR]\n");
    sec = bench_cipher("aes-128-ctr", EVP_aes_128_ctr(), 0, data, bytes, out,
                       rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    printf("\n[AES-128-GCM]\n");
    sec = bench_cipher("aes-128-gcm", EVP_aes_128_gcm(), 1, data, bytes, out,
                       rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    printf("\n[AES-256-GCM]\n");
    sec = bench_cipher("aes-256-gcm", EVP_aes_256_gcm(), 1, data, bytes, out,
                       rounds);
    if (sec > 0)
        print_mibs("OpenSSL", bytes, rounds, sec);

    {
        const EVP_CIPHER *sm4_cbc = EVP_CIPHER_fetch(NULL, "SM4-CBC", NULL);
        const EVP_CIPHER *sm4_ctr = EVP_CIPHER_fetch(NULL, "SM4-CTR", NULL);
        printf("\n[SM4-CBC]\n");
        if (sm4_cbc) {
            sec = bench_cipher("sm4-cbc", sm4_cbc, 0, data, bytes, out, rounds);
            if (sec > 0)
                print_mibs("OpenSSL", bytes, rounds, sec);
            EVP_CIPHER_free((EVP_CIPHER *)sm4_cbc);
        } else {
            printf("  %-28s %s\n", "OpenSSL", "unavailable");
        }
        printf("\n[SM4-CTR]\n");
        if (sm4_ctr) {
            sec = bench_cipher("sm4-ctr", sm4_ctr, 0, data, bytes, out, rounds);
            if (sec > 0)
                print_mibs("OpenSSL", bytes, rounds, sec);
            EVP_CIPHER_free((EVP_CIPHER *)sm4_ctr);
        } else {
            printf("  %-28s %s\n", "OpenSSL", "unavailable");
        }
    }

    free(data);
    free(out);
    printf("\nDone.\n");
    return 0;
}
