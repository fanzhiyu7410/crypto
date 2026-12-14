#include "test_framework.h"
#include "test_ecc_bridge.h"
#include "test_util.h"

#include "common/cpu.h"

#include <string.h>

/*
 * P-256 / SM2 Solinas 域乘的 HW/soft 差分：
 * 域乘本身是编译期选择（Solinas vs 通用 Montgomery），软路径指
 * cl_cpu_features_override(1, 0) 强制下的标量侧 Montgomery 参考实现。
 * 要求：软路径签出的签名在默认（硬）路径下验证通过，反之亦然，
 * 且签名长度一致 —— 软路径结果不得回退。
 */
TEST(fe256_hwsoft, p256_sign_verify)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = "cryptolib fe256 hw soft differential p256";
    uint8_t sig_hw[64], sig_soft[64];
    size_t sig_hw_len = 0, sig_soft_len = 0;
    int rc;

    CHECK_OK(crypto_key_generate(AsymmetricECC256, 0, &key));

    crypto_signature_params_init(&params);
    params.scheme = SignatureECDSA;
    params.digest = DigestSHA256;

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig_hw, sizeof(sig_hw), &sig_hw_len));
    CHECK_SIZE(sig_hw_len, 64);

    cl_cpu_features_override(1, 0);
    rc = crypto_sign(key, &params, msg, sizeof(msg) - 1,
                     sig_soft, sizeof(sig_soft), &sig_soft_len);
    cl_cpu_features_override(0, 0);
    CHECK_OK(rc);
    CHECK_SIZE(sig_soft_len, 64);

    /* 硬签软验 / 软签硬验 */
    cl_cpu_features_override(1, 0);
    rc = crypto_verify(key, &params, msg, sizeof(msg) - 1,
                       sig_hw, sig_hw_len);
    cl_cpu_features_override(0, 0);
    CHECK_OK(rc);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1,
                           sig_soft, sig_soft_len));

    /* 随机 nonce，软硬签名值不必相同，篡改必须失败 */
    sig_soft[0] ^= 0x01;
    CHECK_ERR(crypto_verify(key, &params, msg, sizeof(msg) - 1,
                            sig_soft, sig_soft_len),
              CryptoErrAuth);

    crypto_key_free(key);
}

TEST(fe256_hwsoft, sm2_sign_verify)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const uint8_t msg[] = "cryptolib fe256 hw soft differential sm2";
    uint8_t sig_hw[64], sig_soft[64];
    size_t sig_hw_len = 0, sig_soft_len = 0;
    int rc;

    CHECK_OK(crypto_key_generate(AsymmetricSM2, 0, &key));

    crypto_signature_params_init(&params);
    params.scheme = SignatureSM2;

    CHECK_OK(crypto_sign(key, &params, msg, sizeof(msg) - 1,
                         sig_hw, sizeof(sig_hw), &sig_hw_len));
    CHECK_SIZE(sig_hw_len, 64);

    cl_cpu_features_override(1, 0);
    rc = crypto_sign(key, &params, msg, sizeof(msg) - 1,
                     sig_soft, sizeof(sig_soft), &sig_soft_len);
    cl_cpu_features_override(0, 0);
    CHECK_OK(rc);
    CHECK_SIZE(sig_soft_len, 64);

    cl_cpu_features_override(1, 0);
    rc = crypto_verify(key, &params, msg, sizeof(msg) - 1,
                       sig_hw, sig_hw_len);
    cl_cpu_features_override(0, 0);
    CHECK_OK(rc);
    CHECK_OK(crypto_verify(key, &params, msg, sizeof(msg) - 1,
                           sig_soft, sig_soft_len));

    sig_soft[0] ^= 0x01;
    CHECK_ERR(crypto_verify(key, &params, msg, sizeof(msg) - 1,
                            sig_soft, sig_soft_len),
              CryptoErrAuth);

    crypto_key_free(key);
}
