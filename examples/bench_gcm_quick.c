/* 快速 AES-GCM 吞吐微测（流式口径对齐 bench_hw） */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* glibc -std=c11 下隐藏 CLOCK_MONOTONIC */
#endif
#include "cryptolib.h"
#include "common/cpu.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
#include <windows.h>
static double now_sec(void)
{
    static LARGE_INTEGER f;
    LARGE_INTEGER c;
    if (f.QuadPart == 0)
        QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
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

static void bench_one(const char *name, SymmetricAlgorithm algo, size_t key_len,
                      const uint8_t *data, size_t len, uint8_t *out,
                      size_t out_cap, double min_sec)
{
    CipherParams params;
    CryptoCipher *ctx = NULL;
    uint8_t key[32], nonce[12], aad[16], tag[16];
    size_t written = 0, out_len = 0, tag_len = 0, iters = 0;
    uint64_t nbytes = 0;
    double t0, t1, sec;
    int rc;

    memset(key, 0x5a, sizeof(key));
    memset(nonce, 0x7e, sizeof(nonce));
    memset(aad, 0xa5, sizeof(aad));
    crypto_cipher_params_init(&params);
    params.mode = CipherModeGCM;
    params.padding = PaddingNone;
    params.iv = nonce;
    params.iv_len = sizeof(nonce);

    rc = crypto_cipher_init(&ctx, algo, &params, key, key_len, 1);
    if (rc != CryptoOK || ctx == NULL) {
        printf("%-14s init FAIL %d\n", name, rc);
        return;
    }
    rc = crypto_cipher_update_aad(ctx, aad, sizeof(aad));
    if (rc != CryptoOK) {
        printf("%-14s aad FAIL %d\n", name, rc);
        crypto_cipher_free(ctx);
        return;
    }
    rc = crypto_cipher_update(ctx, data, len, out, out_cap, &written);
    if (rc != CryptoOK || written != len) {
        printf("%-14s warmup FAIL %d\n", name, rc);
        crypto_cipher_free(ctx);
        return;
    }

    t0 = now_sec();
    do {
        rc = crypto_cipher_update(ctx, data, len, out, out_cap, &written);
        if (rc != CryptoOK || written != len)
            break;
        nbytes += len;
        iters++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    sec = t1 - t0;

    (void)crypto_cipher_final(ctx, out, out_cap, &out_len, tag, sizeof(tag),
                              &tag_len);
    crypto_cipher_free(ctx);
    printf("%-14s %7.1f MiB/s  iters=%zu  sec=%.3f\n", name,
           (nbytes / (1024.0 * 1024.0)) / sec, iters, sec);
}

int main(int argc, char **argv)
{
    size_t len = 64u * 1024u * 1024u;
    double min_sec = 1.5;
    uint8_t *data, *out;

    if (argc > 1)
        len = (size_t)strtoull(argv[1], NULL, 10);
    if (argc > 2)
        min_sec = atof(argv[2]);

    data = (uint8_t *)malloc(len);
    out = (uint8_t *)malloc(len + 64);
    if (!data || !out)
        return 1;
    memset(data, 0xA5, len);

    printf("gcm_quick bulk=%zu min_sec=%.2f feat=0x%x\n", len, min_sec,
           (unsigned)cl_cpu_features());
    bench_one("AES-128-GCM", SymmetricAES128, 16, data, len, out, len + 64,
              min_sec);
    bench_one("AES-192-GCM", SymmetricAES192, 24, data, len, out, len + 64,
              min_sec);
    bench_one("AES-256-GCM", SymmetricAES256, 32, data, len, out, len + 64,
              min_sec);
    free(data);
    free(out);
    return 0;
}
