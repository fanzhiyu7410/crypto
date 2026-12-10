/*
 * cryptolib full benchmark (ASCII output for Windows consoles).
 *
 * Covers digests / MAC / AES(+HW) / SM4(+SIMD) / RSA / ECC / SM2 / Ed25519 / X25519.
 * Usage: bench_hw [bulk_bytes [rounds]]
 *   bulk_bytes default 8 MiB; rounds overrides both cipher (default 3) and
 *   digest/HMAC (default 24) round counts.
 *
 * Accel: AES-NI, SHA-NI, PCLMUL; SM4 = T-table software.
 * Asymmetric: software with mont/window optimizations (no dedicated ISA).
 */
#include "cryptolib.h"
#include "common/cpu.h"
#include "digest/digest_internal.h"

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
static void setup_console(void)
{
    SetConsoleOutputCP(65001);
}
#else
#include <time.h>
static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
static void setup_console(void)
{
}
#endif

static void fill_pattern(uint8_t *buf, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        buf[i] = (uint8_t)(i * 131u + 17u);
}

static void print_mibs(const char *name, size_t bytes, int rounds, double sec)
{
    double mibs = ((double)bytes * (double)rounds) / (1024.0 * 1024.0) / sec;
    printf("  %-28s %8.3fs  %10.1f MiB/s\n", name, sec, mibs);
}

static void print_ops(const char *name, int ops, double sec)
{
    printf("  %-28s %8.3fs  %10.1f ops/s\n", name, sec, (double)ops / sec);
}

static double bench_digest(DigestAlgorithm algo, const uint8_t *data, size_t len,
                           int rounds)
{
    uint8_t out[64];
    size_t out_len = 0;
    int i;
    double t0, t1;

    (void)crypto_digest(algo, data, len, out, sizeof(out), &out_len);
    t0 = now_sec();
    for (i = 0; i < rounds; i++)
        (void)crypto_digest(algo, data, len, out, sizeof(out), &out_len);
    t1 = now_sec();
    return t1 - t0;
}

static double bench_hmac(const uint8_t *data, size_t len, int rounds)
{
    uint8_t key[32];
    uint8_t out[32];
    size_t out_len = 0;
    int i;
    double t0, t1;

    memset(key, 0x0b, sizeof(key));
    (void)crypto_hmac(DigestSHA256, key, sizeof(key), data, len, out,
                      sizeof(out), &out_len);
    t0 = now_sec();
    for (i = 0; i < rounds; i++)
        (void)crypto_hmac(DigestSHA256, key, sizeof(key), data, len, out,
                          sizeof(out), &out_len);
    t1 = now_sec();
    return t1 - t0;
}

typedef struct {
    SymmetricAlgorithm algo;
    CipherMode mode;
    PaddingMode padding;
    size_t key_len;
    size_t iv_len;
    int gcm;
    const char *title;
} CipherCase;

static double bench_cipher(const CipherCase *cc, const uint8_t *data, size_t len,
                           uint8_t *out, size_t out_cap, int rounds)
{
    CipherParams params;
    uint8_t key[32];
    uint8_t iv[16];
    uint8_t nonce[12];
    uint8_t aad[16];
    uint8_t tag[16];
    size_t out_len = 0, tag_len = 0;
    int i;
    double t0, t1;
    int rc;

    memset(key, 0x5a, sizeof(key));
    memset(iv, 0x3c, sizeof(iv));
    memset(nonce, 0x7e, sizeof(nonce));
    memset(aad, 0xa5, sizeof(aad));

    crypto_cipher_params_init(&params);
    params.mode = cc->mode;
    params.padding = cc->padding;
    if (cc->gcm) {
        params.iv = nonce;
        params.iv_len = sizeof(nonce);
        params.aad = aad;
        params.aad_len = sizeof(aad);
    } else if (cc->iv_len > 0) {
        params.iv = iv;
        params.iv_len = cc->iv_len;
    }

    rc = crypto_cipher_encrypt(cc->algo, &params, key, cc->key_len, data, len,
                               out, out_cap, &out_len, cc->gcm ? tag : NULL,
                               cc->gcm ? sizeof(tag) : 0,
                               cc->gcm ? &tag_len : NULL);
    if (rc != CryptoOK) {
        fprintf(stderr, "warmup %s failed: %s\n", cc->title,
                crypto_status_string(rc));
        return -1.0;
    }

    t0 = now_sec();
    for (i = 0; i < rounds; i++) {
        rc = crypto_cipher_encrypt(cc->algo, &params, key, cc->key_len, data,
                                   len, out, out_cap, &out_len,
                                   cc->gcm ? tag : NULL,
                                   cc->gcm ? sizeof(tag) : 0,
                                   cc->gcm ? &tag_len : NULL);
        if (rc != CryptoOK) {
            fprintf(stderr, "bench %s failed: %s\n", cc->title,
                    crypto_status_string(rc));
            return -1.0;
        }
    }
    t1 = now_sec();
    return t1 - t0;
}

static void run_cipher_hw(const CipherCase *cc, uint32_t native,
                          const uint8_t *data, size_t len, uint8_t *out,
                          size_t out_cap, int rounds)
{
    double sec_soft, sec_hw;
    int aes = (cc->algo == SymmetricAES128 || cc->algo == SymmetricAES256);
    int sm4 = (cc->algo == SymmetricSM4);

    printf("\n[%s]\n", cc->title);
    cl_cpu_features_override(1, 0);
    sec_soft = bench_cipher(cc, data, len, out, out_cap, rounds);
    if (sec_soft < 0.0)
        return;
    print_mibs("software", len, rounds, sec_soft);

    if (aes && (native & CL_CPU_AESNI)) {
        uint32_t hw = CL_CPU_AESNI;
        const char *label = "AES-NI";
        if (cc->gcm && (native & CL_CPU_PCLMUL)) {
            hw |= CL_CPU_PCLMUL;
            label = "AES-NI+PCLMUL";
        }
        cl_cpu_features_override(1, hw);
        sec_hw = bench_cipher(cc, data, len, out, out_cap, rounds);
        if (sec_hw < 0.0)
            return;
        print_mibs(label, len, rounds, sec_hw);
        printf("  %-28s %8.2fx\n", "speedup", sec_soft / sec_hw);
    } else if (sm4) {
        /* SM4 已用 T 表软件优化；无 AES-NI 类 ISA。CBC 加密还不能块并行。 */
        printf("  %-28s %s\n", "simd/isa", "n/a (T-table software)");
        (void)native;
    } else if (!aes) {
        printf("  %-28s %s\n", "hw", "n/a");
    }
}

static void bench_sign_verify(AsymmetricAlgorithm algo, SignatureScheme scheme,
                              const char *title, int ops)
{
    CryptoKey *key = NULL;
    SignatureParams sp;
    uint8_t msg[32];
    uint8_t sig[512];
    size_t sig_len = 0;
    int i;
    double t0, t1;
    int rc;

    fill_pattern(msg, sizeof(msg));
    printf("\n[%s]\n", title);

    t0 = now_sec();
    rc = crypto_key_generate(algo, 0, &key);
    t1 = now_sec();
    if (rc != CryptoOK) {
        fprintf(stderr, "keygen %s failed: %s\n", title, crypto_status_string(rc));
        return;
    }
    print_ops("keygen", 1, t1 - t0);

    crypto_signature_params_init(&sp);
    sp.scheme = scheme;

    (void)crypto_sign(key, &sp, msg, sizeof(msg), sig, sizeof(sig), &sig_len);
    t0 = now_sec();
    for (i = 0; i < ops; i++)
        (void)crypto_sign(key, &sp, msg, sizeof(msg), sig, sizeof(sig),
                          &sig_len);
    t1 = now_sec();
    print_ops("sign", ops, t1 - t0);

    t0 = now_sec();
    for (i = 0; i < ops; i++)
        (void)crypto_verify(key, &sp, msg, sizeof(msg), sig, sig_len);
    t1 = now_sec();
    print_ops("verify", ops, t1 - t0);
    printf("  %-28s %s\n", "note", "software mont/window");

    crypto_key_free(key);
}

static void bench_agree_pair(AsymmetricAlgorithm algo, const char *title,
                             int ops)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    uint8_t s1[66];
    uint8_t s2[66];
    size_t n1 = 0, n2 = 0;
    int i;
    double t0, t1;

    printf("\n[%s]\n", title);
    if (crypto_key_generate(algo, 0, &a) != CryptoOK ||
        crypto_key_generate(algo, 0, &b) != CryptoOK) {
        fprintf(stderr, "keygen %s failed\n", title);
        crypto_key_free(a);
        crypto_key_free(b);
        return;
    }

    (void)crypto_agree(a, b, s1, sizeof(s1), &n1);
    t0 = now_sec();
    for (i = 0; i < ops; i++) {
        (void)crypto_agree(a, b, s1, sizeof(s1), &n1);
        (void)crypto_agree(b, a, s2, sizeof(s2), &n2);
    }
    t1 = now_sec();
    print_ops("agree (pair)", ops, t1 - t0);
    printf("  %-28s %s\n", "note", "software mont/window");

    crypto_key_free(a);
    crypto_key_free(b);
}

static void bench_sm2_exchange(int ops)
{
    CryptoKey *a = NULL, *b = NULL, *ra = NULL, *rb = NULL;
    Sm2ExchangeParams pa, pb;
    uint8_t ka[16], kb[16], sa[32], sb[32];
    int i;
    double t0, t1;

    printf("\n[SM2 key exchange KAP]\n");
    if (crypto_key_generate(AsymmetricSM2, 0, &a) != CryptoOK ||
        crypto_key_generate(AsymmetricSM2, 0, &b) != CryptoOK ||
        crypto_key_generate(AsymmetricSM2, 0, &ra) != CryptoOK ||
        crypto_key_generate(AsymmetricSM2, 0, &rb) != CryptoOK) {
        fprintf(stderr, "SM2 exchange keygen failed\n");
        goto done;
    }

    crypto_sm2_exchange_params_init(&pa);
    pa.role = Sm2ExchangeInitiator;
    pa.key_len = 16;
    crypto_sm2_exchange_params_init(&pb);
    pb.role = Sm2ExchangeResponder;
    pb.key_len = 16;

    (void)crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, NULL, 0);
    t0 = now_sec();
    for (i = 0; i < ops; i++) {
        (void)crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, NULL, 0);
        (void)crypto_sm2_exchange(&pb, b, rb, a, ra, kb, sb, sa, 32);
    }
    t1 = now_sec();
    print_ops("exchange (A+B)", ops, t1 - t0);
    printf("  %-28s %s\n", "note", "software mont/window");

done:
    crypto_key_free(a);
    crypto_key_free(b);
    crypto_key_free(ra);
    crypto_key_free(rb);
}

int main(int argc, char **argv)
{
    size_t bytes = 8u * 1024u * 1024u;
    int rounds = 3;          /* 对称默认 */
    int digest_rounds = 24;  /* 摘要/HMAC 加长，降低 SHA-NI 短时噪声 */
    uint32_t native;
    uint8_t *data = NULL;
    uint8_t *out = NULL;
    size_t out_cap;
    double sec;
    size_t i;

    static const CipherCase ciphers[] = {
        {SymmetricAES128, CipherModeECB, PaddingNone, 16, 0, 0, "AES-128-ECB"},
        {SymmetricAES128, CipherModeCBC, PaddingPKCS7, 16, 16, 0, "AES-128-CBC"},
        {SymmetricAES128, CipherModeCTR, PaddingNone, 16, 16, 0, "AES-128-CTR"},
        {SymmetricAES128, CipherModeGCM, PaddingNone, 16, 12, 1, "AES-128-GCM"},
        {SymmetricAES256, CipherModeGCM, PaddingNone, 32, 12, 1, "AES-256-GCM"},
        {SymmetricSM4, CipherModeCBC, PaddingPKCS7, 16, 16, 0, "SM4-CBC"},
        {SymmetricSM4, CipherModeCTR, PaddingNone, 16, 16, 0, "SM4-CTR"},
        {SymmetricSM4, CipherModeGCM, PaddingNone, 16, 12, 1, "SM4-GCM"},
    };

    setup_console();

    if (argc >= 2) {
        unsigned long v = strtoul(argv[1], NULL, 10);
        if (v >= 1024ul * 1024ul)
            bytes = (size_t)v;
    }
    if (argc >= 3) {
        unsigned long v = strtoul(argv[2], NULL, 10);
        if (v >= 1ul && v <= 10000ul) {
            rounds = (int)v;
            digest_rounds = (int)v;
        }
    }
    bytes &= ~(size_t)15u;

    native = cl_cpu_features_native();
    printf("cryptolib %s benchmark\n", crypto_version());
#if defined(NDEBUG)
    printf("build=Release\n");
#else
    printf("build=Debug (reconfigure -DCMAKE_BUILD_TYPE=Release for fair numbers)\n");
#endif
    printf("bulk=%zu MiB  cipher_rounds=%d  digest_rounds=%d\n",
           bytes / (1024u * 1024u), rounds, digest_rounds);
    printf("CPU: AES-NI=%s SHA-NI=%s PCLMUL=%s SSSE3=%s AVX2=%s BMI2=%s\n",
           (native & CL_CPU_AESNI) ? "yes" : "no",
           (native & CL_CPU_SHANI) ? "yes" : "no",
           (native & CL_CPU_PCLMUL) ? "yes" : "no",
           (native & CL_CPU_SSSE3) ? "yes" : "no",
           (native & CL_CPU_AVX2) ? "yes" : "no",
           (native & CL_CPU_BMI2) ? "yes" : "no");
    printf("Accel: AES-NI / SHA-NI / PCLMUL; SHA-512 asm/mb4-AVX2; SM4=T-table\n");
    printf("       RSA/ECC/SM2/Ed25519/X25519 = software (mont+window)\n");

    out_cap = bytes + 32;
    data = (uint8_t *)malloc(bytes);
    out = (uint8_t *)malloc(out_cap);
    if (data == NULL || out == NULL) {
        fprintf(stderr, "alloc failed\n");
        free(data);
        free(out);
        return 1;
    }
    fill_pattern(data, bytes);

    printf("\n== Digests / MAC ==\n");

    printf("\n[SHA-256]\n");
    cl_cpu_features_override(1, 0);
    sec = bench_digest(DigestSHA256, data, bytes, digest_rounds);
    print_mibs("software", bytes, digest_rounds, sec);
    if (native & CL_CPU_SHANI) {
        cl_cpu_features_override(1, CL_CPU_SHANI);
        sec = bench_digest(DigestSHA256, data, bytes, digest_rounds);
        print_mibs("SHA-NI", bytes, digest_rounds, sec);
    } else {
        printf("  %-28s %s\n", "SHA-NI", "unavailable");
    }

    printf("\n[SHA-512]\n");
    cl_cpu_features_override(1, 0);
    sec = bench_digest(DigestSHA512, data, bytes, digest_rounds);
    print_mibs("software", bytes, digest_rounds, sec);
    if (native & CL_CPU_BMI2) {
        cl_cpu_features_override(1, CL_CPU_BMI2);
        sec = bench_digest(DigestSHA512, data, bytes, digest_rounds);
        print_mibs("x64-asm-BMI2", bytes, digest_rounds, sec);
    } else {
        printf("  %-28s %s\n", "x64-asm-BMI2", "unavailable");
    }
    /* 双缓冲：两条独立 8MiB 消息。吞吐按 2*bytes 计。 */
    {
        uint8_t *data2 = (uint8_t *)malloc(bytes);
        uint8_t o0[64], o1[64], c0[64], c1[64];
        size_t ol = 0;
        int r;
        double t0, t1;

        if (data2 != NULL) {
            fill_pattern(data2, bytes);
            data2[0] ^= 0x5au;
            cl_cpu_features_override(0, 0);
            (void)crypto_digest(DigestSHA512, data, bytes, c0, sizeof(c0), &ol);
            (void)crypto_digest(DigestSHA512, data2, bytes, c1, sizeof(c1),
                                &ol);
            cl_sha512_mb2(data, data2, bytes, o0, o1);
            if (memcmp(o0, c0, 64) != 0 || memcmp(o1, c1, 64) != 0)
                printf("  %-28s %s\n", "mb2-check", "FAIL (mismatch)");
            else
                printf("  %-28s %s\n", "mb2-check", "ok");

            t0 = now_sec();
            for (r = 0; r < digest_rounds; r++) {
                (void)crypto_digest(DigestSHA512, data, bytes, c0, sizeof(c0),
                                    &ol);
                (void)crypto_digest(DigestSHA512, data2, bytes, c1, sizeof(c1),
                                    &ol);
            }
            t1 = now_sec();
            print_mibs("2x sequential", bytes * 2u, digest_rounds, t1 - t0);

            t0 = now_sec();
            for (r = 0; r < digest_rounds; r++)
                cl_sha512_mb2(data, data2, bytes, o0, o1);
            t1 = now_sec();
            print_mibs("mb2 interleaved", bytes * 2u, digest_rounds, t1 - t0);
            free(data2);
        }
    }
    /* 4 路 AVX2：四条独立 8MiB；吞吐按 4*bytes 计 */
    {
        uint8_t *d[4];
        uint8_t o[4][64], c[4][64];
        size_t ol = 0;
        int r, k;
        double t0, t1;
        int ok = 1;

        d[0] = data;
        d[1] = d[2] = d[3] = NULL;
        for (k = 1; k < 4; k++) {
            d[k] = (uint8_t *)malloc(bytes);
            if (d[k] == NULL)
                ok = 0;
            else {
                fill_pattern(d[k], bytes);
                d[k][0] ^= (uint8_t)(0x11u * (unsigned)k);
            }
        }
        if (ok) {
            cl_cpu_features_override(0, 0);
            for (k = 0; k < 4; k++)
                (void)crypto_digest(DigestSHA512, d[k], bytes, c[k], 64, &ol);
            cl_sha512_mb4(d[0], d[1], d[2], d[3], bytes, o[0], o[1], o[2],
                          o[3]);
            for (k = 0; k < 4; k++) {
                if (memcmp(o[k], c[k], 64) != 0)
                    ok = 0;
            }
            printf("  %-28s %s\n", "mb4-avx2-check",
                   ok ? "ok" : "FAIL (mismatch)");

            t0 = now_sec();
            for (r = 0; r < digest_rounds; r++) {
                for (k = 0; k < 4; k++)
                    (void)crypto_digest(DigestSHA512, d[k], bytes, c[k], 64,
                                        &ol);
            }
            t1 = now_sec();
            print_mibs("4x sequential", bytes * 4u, digest_rounds, t1 - t0);

            if (native & CL_CPU_AVX2) {
                cl_cpu_features_override(1, CL_CPU_AVX2);
                t0 = now_sec();
                for (r = 0; r < digest_rounds; r++)
                    cl_sha512_mb4(d[0], d[1], d[2], d[3], bytes, o[0], o[1],
                                  o[2], o[3]);
                t1 = now_sec();
                print_mibs("mb4 AVX2", bytes * 4u, digest_rounds, t1 - t0);
            } else {
                printf("  %-28s %s\n", "mb4 AVX2", "unavailable");
            }
        }
        for (k = 1; k < 4; k++)
            free(d[k]);
    }

    printf("\n[SM3]\n");
    cl_cpu_features_override(1, 0);
    sec = bench_digest(DigestSM3, data, bytes, digest_rounds);
    print_mibs("software", bytes, digest_rounds, sec);
    printf("  %-28s %s\n", "simd", "n/a (SSSE3 path disabled)");

    printf("\n[HMAC-SHA256]\n");
    cl_cpu_features_override(1, 0);
    sec = bench_hmac(data, bytes, digest_rounds);
    print_mibs("software", bytes, digest_rounds, sec);
    if (native & CL_CPU_SHANI) {
        cl_cpu_features_override(1, CL_CPU_SHANI);
        sec = bench_hmac(data, bytes, digest_rounds);
        print_mibs("SHA-NI", bytes, digest_rounds, sec);
    } else {
        printf("  %-28s %s\n", "SHA-NI", "unavailable");
    }

    printf("\n== Symmetric ==\n");
    for (i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++)
        run_cipher_hw(&ciphers[i], native, data, bytes, out, out_cap, rounds);

    cl_cpu_features_override(0, 0);
    free(data);
    free(out);

    printf("\n== Asymmetric (software mont/window) ==\n");
    bench_sign_verify(AsymmetricRSA2048, SignaturePKCS1v15, "RSA-2048 PKCS1v15",
                      20);
    bench_sign_verify(AsymmetricECC256, SignatureECDSA, "ECDSA P-256", 100);
    bench_sign_verify(AsymmetricSM2, SignatureSM2, "SM2 sign", 100);
    bench_sign_verify(AsymmetricEd25519, SignatureEd25519, "Ed25519", 200);

    bench_agree_pair(AsymmetricECC256, "ECDH P-256", 100);
    bench_agree_pair(AsymmetricX25519, "X25519", 200);
    bench_sm2_exchange(50);

    printf("\nDone.\n");
    return 0;
}
