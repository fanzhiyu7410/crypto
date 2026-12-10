#include "cryptolib.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    CryptoKey *key = NULL;
    SignatureParams params;
    const char *msg = "hello asymmetric";
    uint8_t sig[128];
    size_t sig_len = 0;
    int rc;

    rc = crypto_key_generate(AsymmetricSM2, 0, &key);
    if (rc != CryptoOK) {
        fprintf(stderr, "generate failed: %d\n", rc);
        return 1;
    }

    crypto_signature_params_init(&params);
    params.scheme = SignatureSM2;
    rc = crypto_sign(key, &params, msg, strlen(msg), sig, sizeof(sig),
                     &sig_len);
    if (rc != CryptoOK) {
        fprintf(stderr, "sign failed: %d\n", rc);
        crypto_key_free(key);
        return 1;
    }

    rc = crypto_verify(key, &params, msg, strlen(msg), sig, sig_len);
    printf("SM2 sign/verify: %s (sig_len=%zu)\n",
           rc == CryptoOK ? "ok" : "fail", sig_len);

    crypto_key_free(key);
    return rc == CryptoOK ? 0 : 1;
}
