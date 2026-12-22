/*
 * RSA 私钥运算的常数时间检查，原理与用法见 ctgrind_ecc.c。
 * rsa_import_blob 把 d/p/q/dp/dq/qinv 标成秘密，由它们导出的 Montgomery
 * 上下文、窗口下标和中间值随之带上标记。
 *
 * valgrind 不支持 AVX-512，IFMA 向量内核在这里不会执行；双流模幂的控制流用
 * 标量 radix-2^52 内核检查。素数搜索（密钥生成）不在检查范围内。
 */
#include "bignum/mont_adx.h"
#include "bignum/mont_ifma.h"
#include "common/cpu.h"
#include "common/ct.h"
#include "rsa/rsa.h"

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

#if defined(__x86_64__)
#define SOFT_MODES 3
#else
#define SOFT_MODES 2
#endif

static RsaKey key;
static CryptoRsaKeyBlob full, blob;

static int run_ops(size_t k)
{
    static const uint8_t msg[] = "ctgrind rsa";
    static const AsymmetricPadding pads[] = { AsymmetricPaddingPKCS1v15,
                                              AsymmetricPaddingOAEP };
    static const SignatureScheme schemes[] = { SignaturePKCS1v15,
                                               SignaturePSS };
    uint8_t buf[512], out[512];
    size_t len = 0, n = 0;
    int i;

    for (i = 0; i < 2; i++) {
        MUST(rsa_sign_msg(&key, schemes[i], DigestSHA256, 32, msg, sizeof(msg),
                          buf, sizeof(buf), &len));
        CL_CT_PUBLIC(buf, sizeof(buf));
        MUST(rsa_verify_msg(&key, schemes[i], DigestSHA256, 32, msg,
                            sizeof(msg), buf, len));

        MUST(rsa_encrypt_msg(&key, pads[i], DigestSHA256, NULL, 0, msg,
                             sizeof(msg), buf, sizeof(buf), &len));
        MUST(rsa_decrypt_msg(&key, pads[i], DigestSHA256, NULL, 0, buf, len,
                             out, sizeof(out), &n));
        CL_CT_PUBLIC(out, sizeof(out));
        if (n != sizeof(msg) || memcmp(out, msg, n) != 0)
            return 1;

        /* 篡改后的密文：失败路径同样不得依赖明文 */
        buf[k - 1] ^= 1;
        if (rsa_decrypt_msg(&key, pads[i], DigestSHA256, NULL, 0, buf, len,
                            out, sizeof(out), &n) == CryptoOK &&
            pads[i] == AsymmetricPaddingOAEP)
            return 1;
    }
    return 0;
}

static int run_crt2(void)
{
    Bn base, rp, rq;

    if (cl_ifma_n52_for_n64(key.mont_p.mod_u64_n) <= 0)
        return 0;
    bn_set_u32(&base, 0x12345);
    MUST(bn_mod_exp_mont_crt2(&rp, &rq, &base, &base, &key.dp, &key.dq,
                              &key.mont_p, &key.mont_q));
    return 0;
}

static int run_size(uint32_t bits)
{
    const size_t k = bits / 8;
    int soft, form;

    MUST(rsa_generate(&key, bits));
    MUST(rsa_export_blob(&key, 1, &full));
    for (soft = 0; soft < SOFT_MODES; soft++) {
        if (soft == 2) /* valgrind 能模拟 ADX，但 CPUID 不上报，这里强制打开 */
            cl_cpu_features_override(1, CL_CPU_BMI2 | CL_CPU_ADX);
        else
            cl_cpu_features_override(soft, 0);
        blob = full;
        /* 0：全部 CRT 参数；1：只有 p、q，由库导出其余；2：只有 d */
        for (form = 0; form < 3; form++) {
            if (form == 1)
                blob.dp_len = blob.dq_len = blob.qinv_len = 0;
            else if (form == 2)
                blob.p_len = blob.q_len = 0;
            MUST(rsa_import_blob(&blob, &key));
            if (run_ops(k) != 0 || (form == 0 && run_crt2() != 0))
                return 1;
            rsa_key_clear(&key);
        }
        cl_cpu_features_override(0, 0);
    }
    return 0;
}

int main(void)
{
    static const uint32_t sizes[] = { 1024, 1536, 2048, 3072, 4096 };
    const char *accel = cl_mont_accel_name();
    size_t i;

    printf("ctgrind_rsa: accel=%s\n", accel != NULL ? accel : "none");
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        if (run_size(sizes[i]) != 0) {
            fprintf(stderr, "ctgrind_rsa: %u 位运算结果错误\n",
                    (unsigned)sizes[i]);
            return 1;
        }
        printf("ctgrind_rsa: %u ok\n", (unsigned)sizes[i]);
        fflush(stdout);
    }
    return 0;
}
