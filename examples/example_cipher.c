#include "cryptolib.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    CipherParams params;
    uint8_t key[16];
    uint8_t iv[16];
    uint8_t plain[32];
    uint8_t cipher[48];
    uint8_t recovered[48];
    size_t clen = 0;
    size_t plen = 0;
    int rc;

    memset(key, 0x11, sizeof(key));
    memset(iv, 0x22, sizeof(iv));
    memcpy(plain, "cryptolib AES-CBC demo!!!!!", 28);

    crypto_cipher_params_init(&params);
    params.mode = CipherModeCBC;
    params.iv = iv;
    params.iv_len = sizeof(iv);

    rc = crypto_cipher_encrypt(SymmetricAES128, &params, key, sizeof(key),
                               plain, 28, cipher, sizeof(cipher), &clen,
                               NULL, 0, NULL);
    if (rc != CryptoOK) {
        fprintf(stderr, "encrypt failed: %s\n", crypto_status_string(rc));
        return 1;
    }

    rc = crypto_cipher_decrypt(SymmetricAES128, &params, key, sizeof(key),
                               cipher, clen, recovered, sizeof(recovered),
                               &plen, NULL, 0);
    if (rc != CryptoOK) {
        fprintf(stderr, "decrypt failed: %s\n", crypto_status_string(rc));
        return 1;
    }

    printf("AES-128-CBC roundtrip: %s (plain=%zu cipher=%zu)\n",
           (plen == 28 && memcmp(plain, recovered, 28) == 0) ? "ok" : "fail",
           plen, clen);
    return (plen == 28 && memcmp(plain, recovered, 28) == 0) ? 0 : 1;
}
