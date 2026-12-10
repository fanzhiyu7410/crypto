#include "test_framework.h"
#include "test_util.h"

#include <string.h>

TEST(smoke, version)
{
    CHECK_STR(crypto_version(), CRYPTOLIB_VERSION_STRING);
}

TEST(smoke, status_string)
{
    CHECK_STR(crypto_status_string(CryptoOK), "ok");
    CHECK(crypto_status_string(-9999) != NULL);
}

TEST(smoke, random)
{
    uint8_t a[64];
    uint8_t b[64];
    size_t i;
    int nonzero = 0;

    CHECK_OK(crypto_random(a, sizeof(a)));
    CHECK_OK(crypto_random(b, sizeof(b)));
    CHECK(memcmp(a, b, sizeof(a)) != 0);
    for (i = 0; i < sizeof(a); i++) {
        if (a[i] != 0)
            nonzero = 1;
    }
    CHECK(nonzero);
}

TEST(smoke, hex_util)
{
    uint8_t buf[8];
    size_t len = 0;
    char text[17];

    CHECK_OK(tu_hex_decode("00 01 ff 10", buf, sizeof(buf), &len));
    CHECK_SIZE(len, 4);
    CHECK(buf[0] == 0x00 && buf[3] == 0x10);
    CHECK_STR(tu_hex_encode(buf, 4, text), "0001ff10");
    CHECK(tu_hex_decode("xyz", buf, sizeof(buf), &len) != 0);
}
