#include "bignum/mont_ifma.h"
#include "common/cpu.h"
#include "cryptolib.h"

#include <stdio.h>
#include <string.h>

static int trial(AsymmetricAlgorithm algo, const char *name)
{
    CryptoKey *key = NULL;
    SignatureParams sp;
    uint8_t msg[32];
    uint8_t sig[512];
    size_t sig_len = 0;
    int rc;

    memset(msg, 0xA5, sizeof(msg));
    crypto_signature_params_init(&sp);
    sp.scheme = SignaturePKCS1v15;
    sp.digest = DigestSHA256;

    printf("[%s] ifma=%d\n", name, cl_mont_ifma_available());
    if (crypto_key_generate(algo, 0, &key) != CryptoOK) {
        printf("  keygen fail\n");
        return -1;
    }

    cl_cpu_features_override(0, 0);
    rc = crypto_sign(key, &sp, msg, sizeof(msg), sig, sizeof(sig), &sig_len);
    printf("  sign(ifma) rc=%d len=%zu\n", rc, sig_len);
    rc = crypto_verify(key, &sp, msg, sizeof(msg), sig, sig_len);
    printf("  verify(ifma) rc=%d\n", rc);
    if (rc != CryptoOK) {
        crypto_key_free(key);
        return -1;
    }

    cl_cpu_features_override(1, 0); /* force soft */
    rc = crypto_sign(key, &sp, msg, sizeof(msg), sig, sizeof(sig), &sig_len);
    printf("  sign(soft) rc=%d len=%zu\n", rc, sig_len);
    cl_cpu_features_override(0, 0);
    rc = crypto_verify(key, &sp, msg, sizeof(msg), sig, sig_len);
    printf("  verify(native) soft-sig rc=%d\n", rc);

    crypto_key_free(key);
    cl_cpu_features_override(0, 0);
    return rc == CryptoOK ? 0 : -1;
}

int main(void)
{
    int fails = 0;

    fails += trial(AsymmetricRSA1024, "RSA-1024") != 0;
    fails += trial(AsymmetricRSA2048, "RSA-2048") != 0;
    fails += trial(AsymmetricRSA3072, "RSA-3072") != 0;
    fails += trial(AsymmetricRSA4096, "RSA-4096") != 0;
    printf(fails ? "FAIL\n" : "OK\n");
    return fails ? 1 : 0;
}
