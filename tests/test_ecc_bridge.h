#ifndef TEST_ECC_BRIDGE_H
#define TEST_ECC_BRIDGE_H

#include "cryptolib.h"

#include <stddef.h>
#include <stdint.h>

/* 测试侧: 本库密钥 <-> OpenSSL PEM; ECDSA DER <-> 原始 r||s */

int tu_ecc_write_openssl_pem(const CryptoKey *key,
                             const char *priv_path,
                             const char *pub_path);

int tu_ecc_import_openssl_pem(const char *priv_path,
                              AsymmetricAlgorithm algorithm,
                              CryptoKey **key_out);

int tu_ecdsa_raw_to_der(const uint8_t *raw, size_t raw_len,
                        uint8_t *der, size_t der_cap, size_t *der_len);

int tu_ecdsa_der_to_raw(const uint8_t *der, size_t der_len,
                        size_t field_len,
                        uint8_t *raw, size_t raw_cap, size_t *raw_len);

#endif /* TEST_ECC_BRIDGE_H */
