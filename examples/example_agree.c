#include "cryptolib.h"

#include <stdio.h>
#include <string.h>

static int demo_ecdh(void)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    uint8_t s1[32];
    uint8_t s2[32];
    size_t n1 = 0;
    size_t n2 = 0;
    int rc;

    rc = crypto_key_generate(AsymmetricECC256, 0, &a);
    if (rc != CryptoOK)
        return rc;
    rc = crypto_key_generate(AsymmetricECC256, 0, &b);
    if (rc != CryptoOK) {
        crypto_key_free(a);
        return rc;
    }

    rc = crypto_agree(a, b, s1, sizeof(s1), &n1);
    if (rc == CryptoOK)
        rc = crypto_agree(b, a, s2, sizeof(s2), &n2);

    printf("P-256 ECDH: %s\n",
           (rc == CryptoOK && n1 == n2 && memcmp(s1, s2, n1) == 0) ? "ok"
                                                                   : "fail");

    crypto_key_free(a);
    crypto_key_free(b);
    return rc;
}

static int demo_sm2_exchange(void)
{
    CryptoKey *a = NULL;
    CryptoKey *b = NULL;
    CryptoKey *ra = NULL;
    CryptoKey *rb = NULL;
    Sm2ExchangeParams pa, pb;
    uint8_t ka[16], kb[16];
    uint8_t sa[32], sb[32];
    int rc;

    if (crypto_key_generate(AsymmetricSM2, 0, &a) != CryptoOK ||
        crypto_key_generate(AsymmetricSM2, 0, &b) != CryptoOK ||
        crypto_key_generate(AsymmetricSM2, 0, &ra) != CryptoOK ||
        crypto_key_generate(AsymmetricSM2, 0, &rb) != CryptoOK) {
        crypto_key_free(a);
        crypto_key_free(b);
        crypto_key_free(ra);
        crypto_key_free(rb);
        return CryptoErrInternal;
    }

    crypto_sm2_exchange_params_init(&pa);
    pa.role = Sm2ExchangeInitiator;
    pa.key_len = 16;
    crypto_sm2_exchange_params_init(&pb);
    pb.role = Sm2ExchangeResponder;
    pb.key_len = 16;

    rc = crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, NULL, 0);
    if (rc == CryptoOK)
        rc = crypto_sm2_exchange(&pb, b, rb, a, ra, kb, sb, sa, 32);
    if (rc == CryptoOK)
        rc = crypto_sm2_exchange(&pa, a, ra, b, rb, ka, sa, sb, 32);

    printf("SM2 key exchange: %s\n",
           (rc == CryptoOK && memcmp(ka, kb, 16) == 0) ? "ok" : "fail");

    crypto_key_free(a);
    crypto_key_free(b);
    crypto_key_free(ra);
    crypto_key_free(rb);
    return rc;
}

int main(void)
{
    int rc1 = demo_ecdh();
    int rc2 = demo_sm2_exchange();
    return (rc1 == CryptoOK && rc2 == CryptoOK) ? 0 : 1;
}
