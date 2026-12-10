/*
 * AES-NI / SHA-NI 吞吐对比：纯 C vs 硬件路径。
 * 用法：bench_hw [bytes]   默认 64 MiB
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

static double bench_sha256(const uint8_t *data, size_t len, int rounds)
{
    uint8_t out[32];
    size_t out_len = 0;
    int i;
    double t0, t1;

    /* 预热 */
    (void)crypto_digest(DigestSHA256, data, len, out, sizeof(out), &out_len);

    t0 = now_sec();
    for (i = 0; i < rounds; i++)
        (void)crypto_digest(DigestSHA256, data, len, out, sizeof(out),
                            &out_len);
    t1 = now_sec();
    return t1 - t0;
}

static double bench_aes_ctr(const uint8_t *data, size_t len, uint8_t *out,
                            int rounds)
{
    CipherParams params;
    uint8_t key[16];
    uint8_t iv[16];
    size_t out_len = 0;
    int i;
    double t0, t1;

    memset(key, 0x5a, sizeof(key));
    memset(iv, 0x3c, sizeof(iv));
    crypto_cipher_params_init(&params);
    params.mode = CipherModeCTR;
    params.padding = PaddingNone;
    params.iv = iv;
    params.iv_len = sizeof(iv);

    (void)crypto_cipher_encrypt(SymmetricAES128, &params, key, sizeof(key),
                                data, len, out, len, &out_len, NULL, 0, NULL);

    t0 = now_sec();
    for (i = 0; i < rounds; i++)
        (void)crypto_cipher_encrypt(SymmetricAES128, &params, key, sizeof(key),
                                    data, len, out, len, &out_len, NULL, 0,
                                    NULL);
    t1 = now_sec();
    return t1 - t0;
}

static void print_rate(const char *name, size_t bytes, int rounds, double sec)
{
    double total = (double)bytes * (double)rounds;
    double mibs = (total / (1024.0 * 1024.0)) / sec;
    printf("  %-22s  %8.3f s  %10.1f MiB/s\n", name, sec, mibs);
}

int main(int argc, char **argv)
{
    size_t bytes = 64u * 1024u * 1024u;
    int rounds = 3;
    uint32_t native;
    uint8_t *data = NULL;
    uint8_t *out = NULL;
    double sec_soft, sec_hw;

    if (argc >= 2) {
        unsigned long v = strtoul(argv[1], NULL, 10);
        if (v >= 1024ul * 1024ul)
            bytes = (size_t)v;
    }

    native = cl_cpu_features_native();
    printf("cryptolib %s  bench  size=%zu MiB  rounds=%d\n",
           crypto_version(), bytes / (1024u * 1024u), rounds);
    printf("CPU native: AES-NI=%s  SHA-NI=%s\n",
           (native & CL_CPU_AESNI) ? "yes" : "no",
           (native & CL_CPU_SHANI) ? "yes" : "no");

    data = (uint8_t *)malloc(bytes);
    out = (uint8_t *)malloc(bytes);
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

    printf("\nAES-128-CTR\n");
    cl_cpu_features_override(1, 0);
    sec_soft = bench_aes_ctr(data, bytes, out, rounds);
    print_rate("software", bytes, rounds, sec_soft);

    if (native & CL_CPU_AESNI) {
        cl_cpu_features_override(1, CL_CPU_AESNI);
        sec_hw = bench_aes_ctr(data, bytes, out, rounds);
        print_rate("AES-NI", bytes, rounds, sec_hw);
        printf("  speedup               %8.2fx\n", sec_soft / sec_hw);
    } else {
        printf("  AES-NI                (unavailable)\n");
    }

    cl_cpu_features_override(0, 0);
    free(data);
    free(out);
    return 0;
}
