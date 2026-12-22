/*
 * cryptolib full benchmark (ASCII output for Windows consoles).
 *
 * Covers digests / MAC / AES(+HW) / SM4(+SIMD) / RSA / ECC / SM2 / Ed25519 / X25519.
 * Usage: bench_hw [bulk_bytes [min_sec]] [-Pin] [-AsymOnly]
 *   默认 64 MiB 块，至少跑满 3 秒墙钟（与 bench_openssl / openssl speed -elapsed 对齐）。
 *   固定 rounds 在 AES-HW 上往往只有 0.1–0.2s，睿频会把数字打出数倍抖动。
 *   -Pin（POSIX）：绑到最后一个最高频核并打印核号/频率/governor，
 *   避免 sdm845 这类大小核 SoC 上调度漂移 10~30%（方案 P0）。
 *   -AsymOnly：跳过摘要/对称，只跑非对称（RSA/ECC/SM2/Ed/X25519）。
 *
 * Accel: AES-NI, SHA-NI, PCLMUL; SM4 = AVX2 S-box or x64 T-table.
 * Asymmetric: software（soft_forced）vs ADX/IFMA/arm64-mont。
 */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE /* glibc -std=c11 下隐藏 sched.h 的 CPU_* 宏；bionic 不受影响 */
#endif

#include "cryptolib.h"
#include "common/cpu.h"
#include "digest/digest_internal.h"
#include "bignum/mont_adx.h"
#include "symmetric/sm4_hw.h"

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
static int pin_to_big_core(void)
{
    printf("pin: -Pin 仅支持 POSIX（Windows 用空闲机成对跑）\n");
    return -1;
}
#elif defined(__APPLE__)
#include <pthread.h>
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
/* Darwin 无公开 CPU 亲和 API；提升 QoS 倾向 P 核，便于与 OpenSSL 同口径复测。 */
static int pin_to_big_core(void)
{
    if (pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) != 0) {
        printf("pin: pthread_set_qos_class_self_np 失败\n");
        return -1;
    }
    printf("pin: Darwin QoS=USER_INTERACTIVE（无绑核 API）\n");
    return 0;
}
#else
#include <sched.h>
#include <time.h>
#include <unistd.h>

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}
static void setup_console(void)
{
}
/* -Pin：绑到最后一个最高频核（sdm845 = A75 cpu4-7 的最后一个），
 * 并打印核号 / 最大频率 / governor，便于复测确认同一测量条件（方案 P0）。 */
static int pin_to_big_core(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned long best_freq = 0, freq;
    int best = -1, cpu;
    char path[160], gov[64];
    FILE *f;
    cpu_set_t set;

    if (n < 1)
        n = 1;
    if (n > 1024)
        n = 1024;
    for (cpu = 0; cpu < (int)n; cpu++) {
        freq = 0;
        snprintf(path, sizeof(path),
                 "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", cpu);
        f = fopen(path, "r");
        if (f != NULL) {
            if (fscanf(f, "%lu", &freq) != 1)
                freq = 0;
            fclose(f);
        }
        if (freq > 0 && freq >= best_freq) {
            best_freq = freq;
            best = cpu; /* 同频取最后一个核 */
        }
    }
    if (best < 0)
        best = (int)n - 1;

    CPU_ZERO(&set);
    CPU_SET(best, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        printf("pin: sched_setaffinity(CPU %d) 失败\n", best);
        return -1;
    }
    printf("pin: CPU %d", best);
    if (best_freq > 0)
        printf("  max_freq=%lu kHz", best_freq);
    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_governor", best);
    gov[0] = '\0';
    f = fopen(path, "r");
    if (f != NULL) {
        if (fgets(gov, sizeof(gov), f) != NULL) {
            size_t len = strlen(gov);
            while (len > 0 && (gov[len - 1] == '\n' || gov[len - 1] == '\r'))
                gov[--len] = '\0';
        }
        fclose(f);
    }
    if (gov[0] != '\0')
        printf("  governor=%s", gov);
    printf("\n");
    return best;
}
#endif

static void fill_pattern(uint8_t *buf, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        buf[i] = (uint8_t)(i * 131u + 17u);
}

static volatile uint64_t g_sink;

/* -Json <file>：机器可读 JSONL（每条结果一行），便于逐次对比（方案 P0）。 */
static FILE *g_jsonf = NULL;
static const char *g_section = "";
static int g_pinned_cpu = -1;

/* -Only <子串>：只跑标题包含该子串的项（迭代与采样用） */
static const char *g_only = NULL;
static int g_skip = 0;

/* 返回 1 表示该项要跑 */
static int bench_section(const char *title)
{
    g_section = title;
    g_skip = (g_only != NULL && strstr(title, g_only) == NULL);
    if (!g_skip)
        printf("\n[%s]\n", title);
    return !g_skip;
}

static void print_mibs(const char *name, uint64_t bytes, double sec, int iters)
{
    double mibs = (double)bytes / (1024.0 * 1024.0) / sec;
    printf("  %-28s %8.3fs  %10.1f MiB/s  (iters=%d)\n", name, sec, mibs,
           iters);
    if (g_jsonf != NULL)
        fprintf(g_jsonf,
                "{\"kind\":\"mib\",\"section\":\"%s\",\"name\":\"%s\","
                "\"value\":%.3f,\"sec\":%.3f,\"iters\":%d}\n",
                g_section, name, mibs, sec, iters);
}

static void print_ops(const char *name, int ops, double sec)
{
    printf("  %-28s %8.3fs  %10.1f ops/s  (ops=%d)\n", name, sec,
           (double)ops / sec, ops);
    if (g_jsonf != NULL)
        fprintf(g_jsonf,
                "{\"kind\":\"ops\",\"section\":\"%s\",\"name\":\"%s\","
                "\"value\":%.3f,\"sec\":%.3f,\"ops\":%d}\n",
                g_section, name, (double)ops / sec, sec, ops);
}

static int bench_digest(DigestAlgorithm algo, const uint8_t *data, size_t len,
                        double min_sec, double *out_sec, uint64_t *out_bytes,
                        int *out_iters)
{
    uint8_t out[64];
    size_t out_len = 0;
    int iters = 0;
    double t0, t1;
    uint64_t nbytes = 0;

    if (g_skip)
        return -1;
    if (crypto_digest(algo, data, len, out, sizeof(out), &out_len) != CryptoOK)
        return -1;
    t0 = now_sec();
    do {
        if (crypto_digest(algo, data, len, out, sizeof(out), &out_len) !=
            CryptoOK)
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

static int bench_hmac(const uint8_t *data, size_t len, double min_sec,
                      double *out_sec, uint64_t *out_bytes, int *out_iters)
{
    uint8_t key[32];
    uint8_t out[32];
    size_t out_len = 0;
    int iters = 0;
    double t0, t1;
    uint64_t nbytes = 0;

    memset(key, 0x0b, sizeof(key));
    if (crypto_hmac(DigestSHA256, key, sizeof(key), data, len, out, sizeof(out),
                    &out_len) != CryptoOK)
        return -1;
    if (g_skip)
        return -1;
    t0 = now_sec();
    do {
        if (crypto_hmac(DigestSHA256, key, sizeof(key), data, len, out,
                        sizeof(out), &out_len) != CryptoOK)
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

typedef struct {
    SymmetricAlgorithm algo;
    CipherMode mode;
    PaddingMode padding;
    size_t key_len;
    size_t iv_len;
    int gcm;
    const char *title;
} CipherCase;

/*
 * 流式口径（对齐 openssl speed / bench_openssl）：
 * init/密钥一次；计时圈内连续 update，直到墙钟 >= min_sec；校验 written==len。
 */
static int bench_cipher(const CipherCase *cc, const uint8_t *data, size_t len,
                        uint8_t *out, size_t out_cap, double min_sec,
                        double *out_sec, uint64_t *out_bytes, int *out_iters)
{
    CipherParams params;
    CryptoCipher *ctx = NULL;
    uint8_t key[32];
    uint8_t iv[16];
    uint8_t nonce[12];
    uint8_t aad[16];
    uint8_t tag[16];
    size_t out_len = 0, tag_len = 0, written = 0;
    int iters = 0;
    double t0, t1;
    uint64_t nbytes = 0;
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
    } else if (cc->iv_len > 0) {
        params.iv = iv;
        params.iv_len = cc->iv_len;
    }

    rc = crypto_cipher_init(&ctx, cc->algo, &params, key, cc->key_len, 1);
    if (rc != CryptoOK || ctx == NULL) {
        fprintf(stderr, "init %s failed: %s\n", cc->title,
                crypto_status_string(rc));
        return -1;
    }
    if (cc->gcm) {
        rc = crypto_cipher_update_aad(ctx, aad, sizeof(aad));
        if (rc != CryptoOK) {
            fprintf(stderr, "aad %s failed: %s\n", cc->title,
                    crypto_status_string(rc));
            crypto_cipher_free(ctx);
            return -1;
        }
    }

    rc = crypto_cipher_update(ctx, data, len, out, out_cap, &written);
    if (rc != CryptoOK || written != len) {
        fprintf(stderr, "warmup %s failed: %s written=%zu\n", cc->title,
                crypto_status_string(rc), written);
        crypto_cipher_free(ctx);
        return -1;
    }

    t0 = now_sec();
    do {
        rc = crypto_cipher_update(ctx, data, len, out, out_cap, &written);
        if (rc != CryptoOK || written != len) {
            fprintf(stderr, "bench %s failed: %s written=%zu\n", cc->title,
                    crypto_status_string(rc), written);
            crypto_cipher_free(ctx);
            return -1;
        }
        g_sink ^= (uint64_t)out[0] ^ (uint64_t)out[len - 1] ^ (uint64_t)written;
        nbytes += (uint64_t)len;
        iters++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);

    rc = crypto_cipher_final(ctx, out, out_cap, &out_len, cc->gcm ? tag : NULL,
                             cc->gcm ? sizeof(tag) : 0,
                             cc->gcm ? &tag_len : NULL);
    crypto_cipher_free(ctx);
    if (rc != CryptoOK) {
        fprintf(stderr, "final %s failed: %s\n", cc->title,
                crypto_status_string(rc));
        return -1;
    }
    *out_sec = t1 - t0;
    *out_bytes = nbytes;
    *out_iters = iters;
    return 0;
}

static void run_cipher_hw(const CipherCase *cc, uint32_t native,
                          const uint8_t *data, size_t len, uint8_t *out,
                          size_t out_cap, double min_sec)
{
    double sec_soft = 0, sec_hw = 0;
    uint64_t bytes_soft = 0, bytes_hw = 0;
    int iters_soft = 0, iters_hw = 0;
    int aes = (cc->algo == SymmetricAES128 || cc->algo == SymmetricAES192 ||
               cc->algo == SymmetricAES256);
    int sm4 = (cc->algo == SymmetricSM4);

    if (!bench_section(cc->title))
        return;
    cl_cpu_features_override(1, 0);
    if (bench_cipher(cc, data, len, out, out_cap, min_sec, &sec_soft,
                     &bytes_soft, &iters_soft) != 0)
        return;
    print_mibs("software", bytes_soft, sec_soft, iters_soft);

    if (aes && (native & CL_CPU_AESNI)) {
        uint32_t hw = CL_CPU_AESNI;
        const char *label = "AES-NI";
        /* CTR/ECB/GCM：有 VAES 则走 VAES（GCM 另加 PCLMUL GHASH） */
        if ((native & CL_CPU_VAES) && (native & CL_CPU_AVX512) &&
            (cc->mode == CipherModeCTR || cc->mode == CipherModeECB ||
             cc->gcm)) {
            hw |= CL_CPU_VAES | CL_CPU_AVX512 | CL_CPU_AVX512BW;
            if (cc->gcm && (native & CL_CPU_PCLMUL)) {
                hw |= CL_CPU_PCLMUL;
                if (native & CL_CPU_VPCLMUL) {
                    hw |= CL_CPU_VPCLMUL;
                    label = "VAES+VPCLMUL";
                } else {
                    label = "VAES+PCLMUL";
                }
            } else {
                label = "VAES";
            }
        } else if (cc->gcm && (native & CL_CPU_PCLMUL)) {
            hw |= CL_CPU_PCLMUL;
            label = "AES-NI+PCLMUL";
        }
        cl_cpu_features_override(1, hw);
        if (bench_cipher(cc, data, len, out, out_cap, min_sec, &sec_hw,
                         &bytes_hw, &iters_hw) != 0)
            return;
        print_mibs(label, bytes_hw, sec_hw, iters_hw);
        printf("  %-28s %8.2fx\n", "speedup",
               ((double)bytes_hw / sec_hw) / ((double)bytes_soft / sec_soft));
    } else if (aes && (native & CL_CPU_ARM_AES)) {
        uint32_t hw = CL_CPU_ARM_AES | CL_CPU_ARM_ASIMD;
        const char *label = "ARMv8-AES";

        /* GCM：PMULL GHASH；有 SHA3 时归约走 EOR3 */
        if (cc->gcm && (native & CL_CPU_ARM_PMULL)) {
            hw |= CL_CPU_ARM_PMULL;
            if (native & CL_CPU_ARM_SHA3)
                hw |= CL_CPU_ARM_SHA3;
            label = "ARMv8-AES+PMULL";
        }
        cl_cpu_features_override(1, hw);
        if (bench_cipher(cc, data, len, out, out_cap, min_sec, &sec_hw,
                         &bytes_hw, &iters_hw) != 0)
            return;
        print_mibs(label, bytes_hw, sec_hw, iters_hw);
        printf("  %-28s %8.2fx\n", "speedup",
               ((double)bytes_hw / sec_hw) / ((double)bytes_soft / sec_soft));
    } else if (sm4) {
        /* software=标量 S 盒；加速=x64 T 表汇编（无 SM4 ISA） */
        cl_cpu_features_override(0, 0);
        if (bench_cipher(cc, data, len, out, out_cap, min_sec, &sec_hw,
                         &bytes_hw, &iters_hw) != 0)
            return;
        print_mibs(cl_sm4_accel_name(), bytes_hw, sec_hw, iters_hw);
        printf("  %-28s %8.2fx\n", "speedup",
               ((double)bytes_hw / sec_hw) / ((double)bytes_soft / sec_soft));
        (void)native;
    } else if (!aes) {
        printf("  %-28s %s\n", "hw", "n/a");
    }
}

static void print_ops_labeled(const char *path, const char *op, int ops,
                              double sec)
{
    char label[48];

    snprintf(label, sizeof(label), "%s %s", path, op);
    print_ops(label, ops, sec);
}

/* path: "software" 或加速名；返回 sign/agree ops/s 供 speedup */
static double bench_sign_verify_once(AsymmetricAlgorithm algo,
                                     SignatureScheme scheme, const char *title,
                                     const char *path, double min_sec)
{
    CryptoKey *key = NULL;
    SignatureParams sp;
    uint8_t msg[32];
    uint8_t sig[512];
    size_t sig_len = 0;
    int ops;
    double t0, t1, sign_ops = 0;
    int rc;

    fill_pattern(msg, sizeof(msg));

    rc = crypto_key_generate(algo, 0, &key);
    if (rc != CryptoOK) {
        fprintf(stderr, "keygen %s failed: %s\n", title, crypto_status_string(rc));
        return 0;
    }
    crypto_key_free(key);
    key = NULL;
    ops = 0;
    t0 = now_sec();
    do {
        rc = crypto_key_generate(algo, 0, &key);
        if (rc != CryptoOK) {
            fprintf(stderr, "keygen %s failed: %s\n", title,
                    crypto_status_string(rc));
            return 0;
        }
        crypto_key_free(key);
        key = NULL;
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "keygen", ops, t1 - t0);

    rc = crypto_key_generate(algo, 0, &key);
    if (rc != CryptoOK) {
        fprintf(stderr, "keygen %s failed: %s\n", title, crypto_status_string(rc));
        return 0;
    }

    crypto_signature_params_init(&sp);
    sp.scheme = scheme;
    if (algo == AsymmetricECC384)
        sp.digest = DigestSHA384;
    else if (algo == AsymmetricECC512)
        sp.digest = DigestSHA512;

    (void)crypto_sign(key, &sp, msg, sizeof(msg), sig, sizeof(sig), &sig_len);
    ops = 0;
    t0 = now_sec();
    do {
        (void)crypto_sign(key, &sp, msg, sizeof(msg), sig, sizeof(sig),
                          &sig_len);
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "sign", ops, t1 - t0);
    sign_ops = (double)ops / (t1 - t0);

    ops = 0;
    t0 = now_sec();
    do {
        (void)crypto_verify(key, &sp, msg, sizeof(msg), sig, sig_len);
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "verify", ops, t1 - t0);

    crypto_key_free(key);
    return sign_ops;
}

static void bench_sign_verify(AsymmetricAlgorithm algo, SignatureScheme scheme,
                              const char *title, double min_sec)
{
    const char *accel;
    double soft_sign, hw_sign;

    if (!bench_section(title))
        return;
    cl_cpu_features_override(1, 0);
    soft_sign = bench_sign_verify_once(algo, scheme, title, "software", min_sec);

    cl_cpu_features_override(0, 0);
    accel = cl_mont_accel_name();
    if (accel == NULL) {
        /* 无 ADX/IFMA/arm64-mont 时 soft_forced 与默认同路径 */
        printf("  %-28s %s\n", "note", "default==software (no mont asm)");
        (void)soft_sign;
        return;
    }
    hw_sign = bench_sign_verify_once(algo, scheme, title, accel, min_sec);
    if (soft_sign > 0 && hw_sign > 0)
        printf("  %-28s %8.2fx\n", "speedup(sign)", hw_sign / soft_sign);
}

static double bench_agree_pair_once(AsymmetricAlgorithm algo, const char *title,
                                    const char *path, double min_sec)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    CryptoKey *k = NULL;
    uint8_t s1[96];
    uint8_t s2[96];
    size_t n1 = 0, n2 = 0;
    int ops;
    double t0, t1;

    /* keygen（与 sign 路径同口径单独计量） */
    ops = 0;
    t0 = now_sec();
    do {
        if (crypto_key_generate(algo, 0, &k) != CryptoOK) {
            fprintf(stderr, "keygen %s failed\n", title);
            crypto_key_free(k);
            return 0;
        }
        crypto_key_free(k);
        k = NULL;
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "keygen", ops, t1 - t0);

    if (crypto_key_generate(algo, 0, &a) != CryptoOK ||
        crypto_key_generate(algo, 0, &b) != CryptoOK) {
        fprintf(stderr, "keygen %s failed\n", title);
        crypto_key_free(a);
        crypto_key_free(b);
        return 0;
    }

    (void)crypto_agree(a, b, s1, sizeof(s1), &n1);
    ops = 0;
    t0 = now_sec();
    do {
        (void)crypto_agree(a, b, s1, sizeof(s1), &n1);
        (void)crypto_agree(b, a, s2, sizeof(s2), &n2);
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "agree", ops, t1 - t0);

    crypto_key_free(a);
    crypto_key_free(b);
    return (double)ops / (t1 - t0);
}

static void bench_agree_pair(AsymmetricAlgorithm algo, const char *title,
                             double min_sec)
{
    const char *accel;
    double soft_r, hw_r;

    if (!bench_section(title))
        return;
    cl_cpu_features_override(1, 0);
    soft_r = bench_agree_pair_once(algo, title, "software", min_sec);

    cl_cpu_features_override(0, 0);
    accel = cl_mont_accel_name();
    if (accel == NULL) {
        printf("  %-28s %s\n", "note", "default==software (no mont asm)");
        (void)soft_r;
        return;
    }
    hw_r = bench_agree_pair_once(algo, title, accel, min_sec);
    if (soft_r > 0 && hw_r > 0)
        printf("  %-28s %8.2fx\n", "speedup", hw_r / soft_r);
}

static double bench_sm2_exchange_once(const char *path, double min_sec)
{
    CryptoKey *a = NULL, *b = NULL, *ra = NULL, *rb = NULL;
    Sm2ExchangeParams pa, pb;
    uint8_t ka[16], kb[16], sa[32], sb[32];
    int ops;
    double t0, t1, rate = 0;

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
    ops = 0;
    t0 = now_sec();
    do {
        (void)crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, NULL, 0);
        (void)crypto_sm2_exchange(&pb, b, rb, a, ra, kb, sb, sa, 32);
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "exchange", ops, t1 - t0);
    rate = (double)ops / (t1 - t0);

done:
    crypto_key_free(a);
    crypto_key_free(b);
    crypto_key_free(ra);
    crypto_key_free(rb);
    return rate;
}

static void bench_sm2_exchange(double min_sec)
{
    const char *accel;
    double soft_r, hw_r;

    if (!bench_section("SM2 key exchange KAP"))
        return;
    cl_cpu_features_override(1, 0);
    soft_r = bench_sm2_exchange_once("software", min_sec);

    cl_cpu_features_override(0, 0);
    accel = cl_mont_accel_name();
    if (accel == NULL) {
        printf("  %-28s %s\n", "note", "default==software (no mont asm)");
        (void)soft_r;
        return;
    }
    hw_r = bench_sm2_exchange_once(accel, min_sec);
    if (soft_r > 0 && hw_r > 0)
        printf("  %-28s %8.2fx\n", "speedup", hw_r / soft_r);
}

/* SM2 公钥加密 / 私钥解密（32B 明文，C1C3C2） */
static double bench_sm2_encrypt_once(const char *path, double min_sec)
{
    CryptoKey *key = NULL;
    uint8_t plain[32];
    uint8_t cipher[256];
    uint8_t recovered[64];
    size_t clen = 0, plen = 0;
    int ops;
    double t0, t1, enc_ops = 0;

    fill_pattern(plain, sizeof(plain));
    if (crypto_key_generate(AsymmetricSM2, 0, &key) != CryptoOK) {
        fprintf(stderr, "SM2 encrypt keygen failed\n");
        return 0;
    }
    if (crypto_public_encrypt(key, NULL, plain, sizeof(plain), cipher,
                              sizeof(cipher), &clen) != CryptoOK) {
        fprintf(stderr, "SM2 encrypt warmup failed\n");
        crypto_key_free(key);
        return 0;
    }

    ops = 0;
    t0 = now_sec();
    do {
        if (crypto_public_encrypt(key, NULL, plain, sizeof(plain), cipher,
                                  sizeof(cipher), &clen) != CryptoOK) {
            fprintf(stderr, "SM2 encrypt failed\n");
            crypto_key_free(key);
            return 0;
        }
        g_sink ^= cipher[0] ^ cipher[clen - 1];
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "encrypt", ops, t1 - t0);
    enc_ops = (double)ops / (t1 - t0);

    ops = 0;
    t0 = now_sec();
    do {
        if (crypto_private_decrypt(key, NULL, cipher, clen, recovered,
                                   sizeof(recovered), &plen) != CryptoOK) {
            fprintf(stderr, "SM2 decrypt failed\n");
            crypto_key_free(key);
            return 0;
        }
        g_sink ^= recovered[0];
        ops++;
        t1 = now_sec();
    } while ((t1 - t0) < min_sec);
    print_ops_labeled(path, "decrypt", ops, t1 - t0);

    crypto_key_free(key);
    return enc_ops;
}

static void bench_sm2_encrypt(double min_sec)
{
    const char *accel;
    double soft_r, hw_r;

    if (!bench_section("SM2 encrypt"))
        return;
    cl_cpu_features_override(1, 0);
    soft_r = bench_sm2_encrypt_once("software", min_sec);

    cl_cpu_features_override(0, 0);
    accel = cl_mont_accel_name();
    if (accel == NULL) {
        printf("  %-28s %s\n", "note", "default==software (no mont asm)");
        (void)soft_r;
        return;
    }
    hw_r = bench_sm2_encrypt_once(accel, min_sec);
    if (soft_r > 0 && hw_r > 0)
        printf("  %-28s %8.2fx\n", "speedup", hw_r / soft_r);
}

static void bench_sha512_x86(DigestAlgorithm alg, const uint8_t *data,
                             size_t bytes, double min_sec, uint32_t native)
{
    double sec;
    uint64_t nbytes;
    int iters;

    cl_cpu_features_override(1, CL_CPU_BMI2 | CL_CPU_AVX2);
    if (bench_digest(alg, data, bytes, min_sec, &sec, &nbytes, &iters) == 0)
        print_mibs("AVX2-BMI2", nbytes, sec, iters);
    if (native & CL_CPU_AVX512) {
        cl_cpu_features_override(1, CL_CPU_BMI2 | CL_CPU_AVX2 | CL_CPU_AVX512);
        if (bench_digest(alg, data, bytes, min_sec, &sec, &nbytes, &iters) == 0)
            print_mibs("AVX512-BMI2", nbytes, sec, iters);
    }
}

int main(int argc, char **argv)
{
    size_t bytes = 64u * 1024u * 1024u;
    double min_sec = 3.0;
    int pin = 0;
    int asym_only = 0;
    int pos = 0;
    int ai;
    const char *json_path = NULL;
    uint32_t native;
    uint8_t *data = NULL;
    uint8_t *out = NULL;
    size_t out_cap;
    double sec = 0;
    uint64_t nbytes = 0;
    int iters = 0;
    size_t i;

    static const CipherCase ciphers[] = {
        {SymmetricAES128, CipherModeECB, PaddingNone, 16, 0, 0, "AES-128-ECB"},
        {SymmetricAES128, CipherModeCBC, PaddingPKCS7, 16, 16, 0, "AES-128-CBC"},
        {SymmetricAES128, CipherModeCTR, PaddingNone, 16, 16, 0, "AES-128-CTR"},
        {SymmetricAES128, CipherModeGCM, PaddingNone, 16, 12, 1, "AES-128-GCM"},
        {SymmetricAES192, CipherModeCTR, PaddingNone, 24, 16, 0, "AES-192-CTR"},
        {SymmetricAES192, CipherModeGCM, PaddingNone, 24, 12, 1, "AES-192-GCM"},
        {SymmetricAES256, CipherModeCTR, PaddingNone, 32, 16, 0, "AES-256-CTR"},
        {SymmetricAES256, CipherModeGCM, PaddingNone, 32, 12, 1, "AES-256-GCM"},
        {SymmetricSM4, CipherModeCBC, PaddingPKCS7, 16, 16, 0, "SM4-CBC"},
        {SymmetricSM4, CipherModeCTR, PaddingNone, 16, 16, 0, "SM4-CTR"},
        {SymmetricSM4, CipherModeGCM, PaddingNone, 16, 12, 1, "SM4-GCM"},
    };

    setup_console();

    for (ai = 1; ai < argc; ai++) {
        if (strcmp(argv[ai], "-Pin") == 0) {
            pin = 1;
            continue;
        }
        if (strcmp(argv[ai], "-AsymOnly") == 0) {
            asym_only = 1;
            continue;
        }
        if (strcmp(argv[ai], "-Only") == 0 && ai + 1 < argc) {
            g_only = argv[++ai];
            continue;
        }
        if (strcmp(argv[ai], "-Json") == 0 && ai + 1 < argc) {
            json_path = argv[++ai];
            continue;
        }
        if (pos == 0) {
            unsigned long v = strtoul(argv[ai], NULL, 10);
            if (v >= 1024ul * 1024ul)
                bytes = (size_t)v;
            pos++;
        } else if (pos == 1) {
            double v = strtod(argv[ai], NULL);
            if (v >= 0.5 && v <= 60.0)
                min_sec = v;
            pos++;
        }
    }
    bytes &= ~(size_t)15u;

    if (pin)
        g_pinned_cpu = pin_to_big_core();

    native = cl_cpu_features_native();
    if (json_path != NULL) {
        g_jsonf = fopen(json_path, "w");
        if (g_jsonf == NULL)
            fprintf(stderr, "json: open %s failed\n", json_path);
        else
            fprintf(g_jsonf,
                    "{\"kind\":\"meta\",\"version\":\"%s\",\"release\":%d,"
                    "\"bulk_bytes\":%zu,\"min_sec\":%.1f,\"pinned_cpu\":%d,"
                    "\"native\":%u,\"aesni\":%d,\"shani\":%d,\"pclmul\":%d,"
                    "\"avx2\":%d,\"vaes\":%d,\"avx512\":%d,\"gfni\":%d,"
                    "\"arm_aes\":%d,\"arm_pmull\":%d,\"arm_sha1\":%d,"
                    "\"arm_sha2\":%d,\"arm_sha512\":%d,\"arm_sha3\":%d,\"arm_sm3\":%d,\"arm_sm4\":%d,"
                    "\"arm_asimd\":%d,\"arm_crc32\":%d,\"arm_dotprod\":%d,\"arm_sve2\":%d,\"arm_i8mm\":%d,\"arm_bf16\":%d}\n",
                    crypto_version(),
#if defined(NDEBUG)
                    1,
#else
                    0,
#endif
                    bytes, min_sec, g_pinned_cpu, (unsigned)native,
                    (native & CL_CPU_AESNI) ? 1 : 0,
                    (native & CL_CPU_SHANI) ? 1 : 0,
                    (native & CL_CPU_PCLMUL) ? 1 : 0,
                    (native & CL_CPU_AVX2) ? 1 : 0,
                    (native & CL_CPU_VAES) ? 1 : 0,
                    (native & CL_CPU_AVX512) ? 1 : 0,
                    (native & CL_CPU_GFNI) ? 1 : 0,
                    (native & CL_CPU_ARM_AES) ? 1 : 0,
                    (native & CL_CPU_ARM_PMULL) ? 1 : 0,
                    (native & CL_CPU_ARM_SHA1) ? 1 : 0,
                    (native & CL_CPU_ARM_SHA2) ? 1 : 0,
                    (native & CL_CPU_ARM_SHA512) ? 1 : 0,
                    (native & CL_CPU_ARM_SHA3) ? 1 : 0,
                    (native & CL_CPU_ARM_SM3) ? 1 : 0,
                    (native & CL_CPU_ARM_SM4) ? 1 : 0,
                    (native & CL_CPU_ARM_ASIMD) ? 1 : 0,
                    (native & CL_CPU_ARM_CRC32) ? 1 : 0,
                    (native & CL_CPU_ARM_DOTPROD) ? 1 : 0,
                    (native & CL_CPU_ARM_SVE2) ? 1 : 0,
                    (native & CL_CPU_ARM_I8MM) ? 1 : 0,
                    (native & CL_CPU_ARM_BF16) ? 1 : 0);
    }
    printf("cryptolib %s benchmark\n", crypto_version());
#if defined(NDEBUG)
    printf("build=Release\n");
#else
    printf("build=Debug (reconfigure -DCMAKE_BUILD_TYPE=Release for fair numbers)\n");
#endif
    printf("bulk=%zu MiB  min_sec=%.1f  (digest==cipher; pair with bench_openssl)\n",
           bytes / (1024u * 1024u), min_sec);
    printf("CPU: AES-NI=%s SHA-NI=%s PCLMUL=%s AVX2=%s VAES=%s AVX512=%s GFNI=%s\n",
           (native & CL_CPU_AESNI) ? "yes" : "no",
           (native & CL_CPU_SHANI) ? "yes" : "no",
           (native & CL_CPU_PCLMUL) ? "yes" : "no",
           (native & CL_CPU_AVX2) ? "yes" : "no",
           (native & CL_CPU_VAES) ? "yes" : "no",
           (native & CL_CPU_AVX512) ? "yes" : "no",
           (native & CL_CPU_GFNI) ? "yes" : "no");
    printf("ARM:  AES=%s PMULL=%s SHA1=%s SHA2=%s SHA512=%s SHA3=%s SM3=%s SM4=%s\n",
           (native & CL_CPU_ARM_AES) ? "yes" : "no",
           (native & CL_CPU_ARM_PMULL) ? "yes" : "no",
           (native & CL_CPU_ARM_SHA1) ? "yes" : "no",
           (native & CL_CPU_ARM_SHA2) ? "yes" : "no",
           (native & CL_CPU_ARM_SHA512) ? "yes" : "no",
           (native & CL_CPU_ARM_SHA3) ? "yes" : "no",
           (native & CL_CPU_ARM_SM3) ? "yes" : "no",
           (native & CL_CPU_ARM_SM4) ? "yes" : "no");
    printf("ARM2: ASIMD=%s CRC32=%s DOTPROD=%s SVE2=%s I8MM=%s BF16=%s\n",
           (native & CL_CPU_ARM_ASIMD) ? "yes" : "no",
           (native & CL_CPU_ARM_CRC32) ? "yes" : "no",
           (native & CL_CPU_ARM_DOTPROD) ? "yes" : "no",
           (native & CL_CPU_ARM_SVE2) ? "yes" : "no",
           (native & CL_CPU_ARM_I8MM) ? "yes" : "no",
           (native & CL_CPU_ARM_BF16) ? "yes" : "no");
    printf("Accel: AES-NI/VAES 或 ARMv8 AES; GHASH PCLMUL/soft; SHA-NI 或 ARMv8 SHA2\n");
    printf("       RSA/ECC/SM2: soft vs ADX/IFMA/arm64-mont; Ed/X25519: soft vs fe64\n");
    if (asym_only)
        printf("mode=AsymOnly (skip digests/symmetric)\n");

    if (!asym_only) {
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

    bench_section("SHA-256");
    cl_cpu_features_override(1, 0);
    if (bench_digest(DigestSHA256, data, bytes, min_sec, &sec, &nbytes,
                     &iters) == 0)
        print_mibs("software", nbytes, sec, iters);
    if (native & CL_CPU_BMI2) {
        cl_cpu_features_override(1, CL_CPU_BMI2);
        if (bench_digest(DigestSHA256, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("x64-asm-BMI2", nbytes, sec, iters);
    } else {
        if (!g_skip)
            printf("  %-28s %s\n", "x64-asm-BMI2", "unavailable");
    }
    if (native & CL_CPU_SHANI) {
        cl_cpu_features_override(1, CL_CPU_SHANI);
        if (bench_digest(DigestSHA256, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("SHA-NI", nbytes, sec, iters);
    } else if (native & CL_CPU_ARM_SHA2) {
        cl_cpu_features_override(1, CL_CPU_ARM_SHA2 | CL_CPU_ARM_ASIMD);
        if (bench_digest(DigestSHA256, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("ARMv8-SHA2", nbytes, sec, iters);
    } else {
        if (!g_skip)
            printf("  %-28s %s\n", "SHA-NI/ARMv8-SHA2", "unavailable");
    }

    bench_section("SHA-384");
    cl_cpu_features_override(1, 0);
    if (bench_digest(DigestSHA384, data, bytes, min_sec, &sec, &nbytes,
                     &iters) == 0)
        print_mibs("software", nbytes, sec, iters);
    if ((native & CL_CPU_BMI2) && (native & CL_CPU_AVX2)) {
        bench_sha512_x86(DigestSHA384, data, bytes, min_sec, native);
#if defined(__aarch64__)
    } else if (native & CL_CPU_ARM_SHA512) {
        /* SHA-384 与 SHA-512 共用压缩核；有 SHA512 ISA 时优先测 ISA */
        cl_cpu_features_override(1, CL_CPU_ARM_SHA512 | CL_CPU_ARM_ASIMD);
        if (bench_digest(DigestSHA384, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("ARMv8-SHA512", nbytes, sec, iters);
        cl_cpu_features_override(1, CL_CPU_ARM_ASIMD); /* 无 SHA512 → arm64.S */
        if (bench_digest(DigestSHA384, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("arm64-asm", nbytes, sec, iters);
    } else {
        cl_cpu_features_override(0, 0);
        if (bench_digest(DigestSHA384, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("arm64-asm", nbytes, sec, iters);
#else
    } else {
        if (!g_skip)
            printf("  %-28s %s\n", "x64-asm-BMI2", "unavailable");
#endif
    }

    bench_section("SHA-512");
    cl_cpu_features_override(1, 0);
    if (bench_digest(DigestSHA512, data, bytes, min_sec, &sec, &nbytes,
                     &iters) == 0)
        print_mibs("software", nbytes, sec, iters);
    if ((native & CL_CPU_BMI2) && (native & CL_CPU_AVX2)) {
        bench_sha512_x86(DigestSHA512, data, bytes, min_sec, native);
#if defined(__aarch64__)
    } else if (native & CL_CPU_ARM_SHA512) {
        cl_cpu_features_override(1, CL_CPU_ARM_SHA512 | CL_CPU_ARM_ASIMD);
        if (bench_digest(DigestSHA512, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("ARMv8-SHA512", nbytes, sec, iters);
        cl_cpu_features_override(1, CL_CPU_ARM_ASIMD);
        if (bench_digest(DigestSHA512, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("arm64-asm", nbytes, sec, iters);
    } else {
        cl_cpu_features_override(0, 0);
        if (bench_digest(DigestSHA512, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("arm64-asm", nbytes, sec, iters);
#else
    } else {
        if (!g_skip)
            printf("  %-28s %s\n", "x64-asm-BMI2", "unavailable");
#endif
    }

    bench_section("SHA3-256");
    cl_cpu_features_override(1, 0);
    if (bench_digest(DigestSHA3_256, data, bytes, min_sec, &sec, &nbytes,
                     &iters) == 0)
        print_mibs("software", nbytes, sec, iters);
    if (native & CL_CPU_AVX2) {
        cl_cpu_features_override(1, CL_CPU_AVX2);
        if (bench_digest(DigestSHA3_256, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("AVX2", nbytes, sec, iters);
    } else if ((native & CL_CPU_ARM_SHA3) &&
               (cl_cpu_features_override(1, native), cl_keccak_armv8_available())) {
        cl_cpu_features_override(1, CL_CPU_ARM_SHA3 | CL_CPU_ARM_ASIMD);
        if (bench_digest(DigestSHA3_256, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("ARMv8-SHA3", nbytes, sec, iters);
    } else {
        if (!g_skip)
            printf("  %-28s %s\n", "AVX2/ARMv8-SHA3", "unavailable");
    }

    bench_section("SM3");
    cl_cpu_features_override(1, 0);
    if (bench_digest(DigestSM3, data, bytes, min_sec, &sec, &nbytes, &iters) ==
        0)
        print_mibs("software", nbytes, sec, iters);
    if (native & CL_CPU_BMI2) {
        cl_cpu_features_override(1, CL_CPU_BMI2);
        if (bench_digest(DigestSM3, data, bytes, min_sec, &sec, &nbytes,
                         &iters) == 0)
            print_mibs("x64-asm-BMI2", nbytes, sec, iters);
    } else {
        if (!g_skip)
            printf("  %-28s %s\n", "x64-asm-BMI2", "unavailable");
    }

    bench_section("HMAC-SHA256");
    cl_cpu_features_override(1, 0);
    if (bench_hmac(data, bytes, min_sec, &sec, &nbytes, &iters) == 0)
        print_mibs("software", nbytes, sec, iters);
    if (native & CL_CPU_SHANI) {
        cl_cpu_features_override(1, CL_CPU_SHANI);
        if (bench_hmac(data, bytes, min_sec, &sec, &nbytes, &iters) == 0)
            print_mibs("SHA-NI", nbytes, sec, iters);
    } else if (native & CL_CPU_ARM_SHA2) {
        cl_cpu_features_override(1, CL_CPU_ARM_SHA2 | CL_CPU_ARM_ASIMD);
        if (bench_hmac(data, bytes, min_sec, &sec, &nbytes, &iters) == 0)
            print_mibs("ARMv8-SHA2", nbytes, sec, iters);
    } else {
        if (!g_skip)
            printf("  %-28s %s\n", "SHA-NI/ARMv8-SHA2", "unavailable");
    }

    printf("\n== Symmetric ==\n");
    for (i = 0; i < sizeof(ciphers) / sizeof(ciphers[0]); i++)
        run_cipher_hw(&ciphers[i], native, data, bytes, out, out_cap, min_sec);

    cl_cpu_features_override(0, 0);
    free(data);
    free(out);
    if (g_sink == 0xdeadbeefULL)
        fprintf(stderr, "sink\n");
    } /* !asym_only */

    printf("\n== Asymmetric ==\n");
    printf("  (software=soft_forced; accel=ADX/IFMA/arm64-mont)\n");
    printf("  (asym also uses min_sec=%.1f wall; avoid short-burst turbo bias)\n",
           min_sec);
    bench_sign_verify(AsymmetricRSA2048, SignaturePKCS1v15, "RSA-2048 PKCS1v15",
                      min_sec);
    bench_sign_verify(AsymmetricRSA3072, SignaturePKCS1v15, "RSA-3072 PKCS1v15",
                      min_sec);
    bench_sign_verify(AsymmetricRSA4096, SignaturePKCS1v15, "RSA-4096 PKCS1v15",
                      min_sec);
    bench_sign_verify(AsymmetricECC256, SignatureECDSA, "ECDSA P-256", min_sec);
    bench_sign_verify(AsymmetricECC384, SignatureECDSA, "ECDSA P-384", min_sec);
    bench_sign_verify(AsymmetricECC512, SignatureECDSA, "ECDSA P-521", min_sec);
    bench_sign_verify(AsymmetricSM2, SignatureSM2, "SM2 sign", min_sec);
    bench_sign_verify(AsymmetricEd25519, SignatureEd25519, "Ed25519", min_sec);

    bench_agree_pair(AsymmetricECC256, "ECDH P-256", min_sec);
    bench_agree_pair(AsymmetricECC384, "ECDH P-384", min_sec);
    bench_agree_pair(AsymmetricECC512, "ECDH P-521", min_sec);
    bench_agree_pair(AsymmetricX25519, "X25519", min_sec);
    bench_sm2_exchange(min_sec);
    bench_sm2_encrypt(min_sec);

    printf("\nDone.\n");
    if (g_jsonf != NULL)
        fclose(g_jsonf);
    return 0;
}
