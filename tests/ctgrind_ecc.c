/*
 * 常数时间检查。库内把 nonce 和私钥标成“未初始化”（CL_CT_SECRET），
 * memcheck 随后会报告任何依赖它们的条件跳转和内存下标：
 *
 *   cmake -S . -B build-ct -DCRYPTOLIB_CTGRIND=ON
 *   cmake --build build-ct
 *   valgrind --error-exitcode=1 build-ct/tests/ctgrind_ecc
 *
 * 加参数 canary 会故意按秘密分支一次，用来确认检查本身有效（应当报错）。
 */
#include "common/cpu.h"
#include "common/ct.h"
#include "ecc/ecc.h"
#include "sm2/sm2.h"

#include <stdio.h>
#include <string.h>

#define MUST(e)                                                                \
    do {                                                                       \
        int rc_ = (e);                                                         \
        CL_CT_PUBLIC(&rc_, sizeof(rc_));                                       \
        if (rc_ != CryptoOK) {                                                 \
            fprintf(stderr, "%s:%d rc=%d\n", __FILE__, __LINE__, rc_);         \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static EccKey a, b, ea, eb;

static int run_ecdsa_ecdh(AsymmetricAlgorithm alg)
{
    static const uint8_t msg[] = "ctgrind";
    CryptoEccKeyBlob blob;
    uint8_t sig[132], s1[66], s2[66];
    size_t len;
    int i;

    MUST(ecc_generate(&a, alg));
    MUST(ecc_generate(&b, alg));
    for (i = 0; i < 3; i++) {
        MUST(ecc_sign(&a, DigestSHA256, msg, sizeof(msg), sig, sizeof(sig),
                      &len));
        CL_CT_PUBLIC(sig, sizeof(sig));
        MUST(ecc_verify(&a, DigestSHA256, msg, sizeof(msg), sig, len));
        MUST(ecc_agree(&a, &b, s1, sizeof(s1), &len));
        MUST(ecc_agree(&b, &a, s2, sizeof(s2), &len));
        CL_CT_PUBLIC(s1, sizeof(s1));
        CL_CT_PUBLIC(s2, sizeof(s2));
        if (memcmp(s1, s2, len) != 0)
            return 1;
    }
    MUST(ecc_export_blob(&a, 1, &blob));
    ecc_key_clear(&a);
    MUST(ecc_import_blob(&blob, &a));
    ecc_key_clear(&a);
    ecc_key_clear(&b);
    return 0;
}

static int run_sm2(void)
{
    static const uint8_t msg[] = "ctgrind sm2 plaintext";
    static const uint8_t id[] = "1234567812345678";
    uint8_t sig[64], ct[200], pt[64], k1[32], k2[32];
    size_t len, n;
    int i;

    MUST(ecc_generate(&a, AsymmetricSM2));
    MUST(ecc_generate(&b, AsymmetricSM2));
    MUST(ecc_generate(&ea, AsymmetricSM2));
    MUST(ecc_generate(&eb, AsymmetricSM2));
    for (i = 0; i < 3; i++) {
        MUST(sm2_sign(&a, NULL, 0, msg, sizeof(msg), sig, sizeof(sig), &len));
        CL_CT_PUBLIC(sig, sizeof(sig));
        MUST(sm2_verify(&a, NULL, 0, msg, sizeof(msg), sig, len));

        MUST(sm2_encrypt(&a, msg, sizeof(msg), ct, sizeof(ct), &n));
        CL_CT_PUBLIC(ct, sizeof(ct));
        MUST(sm2_decrypt(&a, ct, n, pt, sizeof(pt), &len));
        CL_CT_PUBLIC(pt, sizeof(pt));
        if (len != sizeof(msg) || memcmp(pt, msg, len) != 0)
            return 1;

        /* 第一轮走一次性表，第二轮起走缓存表 */
        MUST(sm2_exchange(Sm2ExchangeInitiator, &a, &ea, &b, &eb, id, 16, id,
                          16, k1, sizeof(k1), NULL, NULL, 0));
        MUST(sm2_exchange(Sm2ExchangeResponder, &b, &eb, &a, &ea, id, 16, id,
                          16, k2, sizeof(k2), NULL, NULL, 0));
        CL_CT_PUBLIC(k1, sizeof(k1));
        CL_CT_PUBLIC(k2, sizeof(k2));
        if (memcmp(k1, k2, sizeof(k1)) != 0)
            return 1;
    }
    ecc_key_clear(&a);
    ecc_key_clear(&b);
    ecc_key_clear(&ea);
    ecc_key_clear(&eb);
    return 0;
}

int main(int argc, char **argv)
{
    int soft;

    if (argc > 1 && strcmp(argv[1], "canary") == 0) {
        volatile int secret = 1;

        CL_CT_SECRET((void *)&secret, sizeof(secret));
        if (secret)
            puts("canary");
        return 0;
    }
    for (soft = 0; soft < 2; soft++) {
        cl_cpu_features_override(soft, 0);
        if (run_ecdsa_ecdh(AsymmetricECC256) != 0 ||
            run_ecdsa_ecdh(AsymmetricECC384) != 0 ||
            run_ecdsa_ecdh(AsymmetricECC512) != 0 || run_sm2() != 0) {
            fprintf(stderr, "ctgrind_ecc: 运算结果错误\n");
            return 1;
        }
    }
    puts("ctgrind_ecc: ok");
    return 0;
}
