#ifndef CRYPTOLIB_SM2_H
#define CRYPTOLIB_SM2_H

#include <stddef.h>
#include <stdint.h>

#include "ecc/ecc.h"

#define SM2_DEFAULT_USER_ID "1234567812345678"
#define SM2_DEFAULT_USER_ID_LEN 16
#define SM2_C1_LEN 65 /* 0x04 || x || y */
#define SM2_C3_LEN 32

int sm2_compute_za(const EccKey *key,
                   const uint8_t *user_id, size_t user_id_len,
                   uint8_t za[32]);

int sm2_sign(const EccKey *key,
             const uint8_t *user_id, size_t user_id_len,
             const uint8_t *msg, size_t msg_len,
             uint8_t *sig, size_t sig_cap, size_t *sig_len);

int sm2_verify(const EccKey *key,
               const uint8_t *user_id, size_t user_id_len,
               const uint8_t *msg, size_t msg_len,
               const uint8_t *sig, size_t sig_len);

int sm2_encrypt(const EccKey *key,
                const uint8_t *in, size_t in_len,
                uint8_t *out, size_t out_cap, size_t *out_len);

int sm2_decrypt(const EccKey *key,
                const uint8_t *in, size_t in_len,
                uint8_t *out, size_t out_cap, size_t *out_len);

#endif /* CRYPTOLIB_SM2_H */
