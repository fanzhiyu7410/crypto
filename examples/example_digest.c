#include "cryptolib.h"

#include <stdio.h>
#include <string.h>

int main(void)
{
    const char *msg = "cryptolib";
    uint8_t out[64];
    size_t out_len = 0;
    size_t i;
    int rc;

    rc = crypto_digest(DigestSHA256, msg, strlen(msg), out, sizeof(out),
                       &out_len);
    if (rc != CryptoOK) {
        fprintf(stderr, "digest failed: %d\n", rc);
        return 1;
    }

    printf("SHA-256(\"%s\") = ", msg);
    for (i = 0; i < out_len; i++)
        printf("%02x", out[i]);
    printf("\n");
    return 0;
}
