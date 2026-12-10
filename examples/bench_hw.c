/*
 * AES-NI / SHA-NI 吞吐对比：纯 C vs 硬件路径。
 * 覆盖 SHA-256、AES-128 ECB/CBC/CTR/GCM。
 * 用法：bench_hw [bytes]   默认 16 MiB
 */
#include "cryptolib.h"
#include "common/cpu.h"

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

static void fill_pattern(uint8_t *buf, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        buf[i] = (uint8_t)(i * 131u + 17u);
}

static void print_rate(const char *name, size_t bytes, int rounds, double sec)
{
    double total = (double)bytes * (double)rounds;
    double mibs = (total / (1024.0 * 1024.0)) / sec;
    printf("  %-22s  %8.3f s  %10.1f MiB/s\n", name, sec, mibs);
}

static double bench_sha256(const uint8_t *data, size_t len, int rounds)
{
    uint8_t out[32];
    size_t out_len = 0;
    int i;
    double t0, t1;

    (void)crypto_digest(DigestSHA256, data, len, out, sizeof(out), &out_len);
    t0 = now_sec();
    for (i = 0; i < rounds; i++)
        (void)crypto_digest(DigestSHA256, data, len, out, sizeof(out),
                            &out_len);
    t1 = now_sec();
    return t1 - t0;
}

typedef struct {
    CipherMode mode;
    PaddingMode padding;
    size_t iv_len; /* 0 = ECB */
    int gcm;
    const char *title;
} AesCase;

static double bench_aes_case(const AesCase *ac, const uint8_t *data, size_t len,
                             uint8_t *out, size_t out_cap, int rounds)
{
    CipherParams params;
    uint8_t key[16];
    uint8_t iv[16];
    uint8_t nonce[12];
    uint8_t aad[16];
    uint8_t tag[16];
    size_t out_len = 0;
    size_t tag_len = 0;
    int i;
    double t0, t1;
    int rc;

    memset(key, 0x5a, sizeof(key));
    memset(iv, 0x3c, sizeof(iv));
    memset(nonce, 0x7e, sizeof(nonce));
    memset(aad, 0xa5, sizeof(aad));

    crypto_cipher_params_init(&params);
    params.mode = ac->mode;
    params.padding = ac->padding;
    if (ac->gcm) {
        params.iv = nonce;
        params.iv_len = sizeof(nonce);
        params.aad = aad;
        params.aad_len = sizeof(aad);
    } else if (ac->iv_len > 0) {
        params.iv = iv;
        params.iv_len = ac->iv_len;
    }

    rc = crypto_cipher_encrypt(SymmetricAES128, &params, key, sizeof(key), data,
                               len, out, out_cap, &out_len,
                               ac->gcm ? tag : NULL, ac->gcm ? sizeof(tag) : 0,
                               ac->gcm ? &tag_len : NULL);
    if (rc != CryptoOK) {
        fprintf(stderr, "warmup %s failed: %s\n", ac->title,
                crypto_status_string(rc));
        return -1.0;
    }

    t0 = now_sec();
    for (i = 0; i < rounds; i++) {
        rc = crypto_cipher_encrypt(SymmetricAES128, &params, key, sizeof(key),
                                   data, len, out, out_cap, &out_len,
                                   ac->gcm ? tag : NULL,
                                   ac->gcm ? sizeof(tag) : 0,
                                   ac->gcm ? &tag_len : NULL);
        if (rc != CryptoOK) {
            fprintf(stderr, "bench %s failed: %s\n", ac->title,
                    crypto_status_string(rc));
            return -1.0;
        }
    }
    t1 = now_sec();
    return t1 - t0;
}

static void run_aes_case(const AesCase *ac, uint32_t native, const uint8_t *data,
                         size_t len, uint8_t *out, size_t out_cap, int rounds)
{
    double sec_soft, sec_hw;

    printf("\n%s\n", ac->title);

    cl_cpu_features_override(1, 0);
    sec_soft = bench_aes_case(ac, data, len, out, out_cap, rounds);
    if (sec_soft < 0.0)
        return;
    print_rate("software", len, rounds, sec_soft);

    if (native & CL_CPU_AESNI) {
        uint32_t hw = CL_CPU_AESNI;
        const char *label = "AES-NI";

        if ((native & CL_CPU_PCLMUL) && ac->gcm) {
            hw |= CL_CPU_PCLMUL;
            label = "AES-NI+PCLMUL";
        }
        cl_cpu_features_override(1, hw);
        sec_hw = bench_aes_case(ac, data, len, out, out_cap, rounds);
        if (sec_hw < 0.0)
            return;
        print_rate(label, len, rounds, sec_hw);
        printf("  speedup               %8.2fx\n", sec_soft / sec_hw);
    } else {
        printf("  AES-NI                (unavailable)\n");
    }
}

int main(int argc, char **argv)
{
    size_t bytes = 16u * 1024u * 1024u;
    int rounds = 3;
    uint32_t native;
    uint8_t *data = NULL;
    uint8_t *out = NULL;
    size_t out_cap;
    double sec_soft, sec_hw;
    static const AesCase cases[] = {
        {CipherModeECB, PaddingNone, 0, 0, "AES-128-ECB"},
        {CipherModeCBC, PaddingPKCS7, 16, 0, "AES-128-CBC"},
        {CipherModeCTR, PaddingNone, 16, 0, "AES-128-CTR"},
        {CipherModeGCM, PaddingNone, 12, 1, "AES-128-GCM"},
    };
    size_t i;

    if (argc >= 2) {
        unsigned long v = strtoul(argv[1], NULL, 10);
        if (v >= 1024ul * 1024ul)
            bytes = (size_t)v;
    }
    /* ECB/CBC 要求整块；GCM/CTR 任意长度。统一向下对齐到 16。 */
    bytes &= ~(size_t)15u;

    native = cl_cpu_features_native();
    printf("cryptolib %s  bench  size=%zu MiB  rounds=%d\n", crypto_version(),
           bytes / (1024u * 1024u), rounds);
    printf("CPU native: AES-NI=%s  SHA-NI=%s  PCLMUL=%s\n",
           (native & CL_CPU_AESNI) ? "yes" : "no",
           (native & CL_CPU_SHANI) ? "yes" : "no",
           (native & CL_CPU_PCLMUL) ? "yes" : "no");

    out_cap = bytes + 32; /* CBC PKCS7 最多多一块 */
    data = (uint8_t *)malloc(bytes);
    out = (uint8_t *)malloc(out_cap);
    if (data == NULL || out == NULL) {
        fprintf(stderr, "alloc failed\n");
        free(data);
        free(out);
        return 1;
    }
    fill_pattern(data, bytes);

    printf("\nSHA-256\n");
    cl_cpu_features_override(1, 0);
    sec_soft = bench_sha256(data, bytes, rounds);
    print_rate("software", bytes, rounds, sec_soft);
    if (native & CL_CPU_SHANI) {
        cl_cpu_features_override(1, CL_CPU_SHANI);
        sec_hw = bench_sha256(data, bytes, rounds);
        print_rate("SHA-NI", bytes, rounds, sec_hw);
        printf("  speedup               %8.2fx\n", sec_soft / sec_hw);
    } else {
        printf("  SHA-NI                (unavailable)\n");
    }

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        run_aes_case(&cases[i], native, data, bytes, out, out_cap, rounds);

    cl_cpu_features_override(0, 0);
    free(data);
    free(out);
    return 0;
}
