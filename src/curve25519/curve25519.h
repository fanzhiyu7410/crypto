#ifndef CRYPTOLIB_CURVE25519_H
#define CRYPTOLIB_CURVE25519_H

#include <stddef.h>
#include <stdint.h>

#include "cryptolib.h"

typedef struct {
    AsymmetricAlgorithm algorithm; /* Ed25519 或 X25519 */
    uint8_t seed[32];              /* Ed25519: 种子; X25519: 私钥字节 */
    uint8_t pub[32];
    int has_private;
} C25519Key;

int c25519_generate(C25519Key *key, AsymmetricAlgorithm algorithm);
void c25519_key_clear(C25519Key *key);
int c25519_import_blob(const CryptoEccKeyBlob *blob, C25519Key *key);
int c25519_export_blob(const C25519Key *key, int is_private,
                       CryptoEccKeyBlob *blob);

int ed25519_sign(const C25519Key *key,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig, size_t sig_cap, size_t *sig_len);
int ed25519_verify(const C25519Key *key,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len);

int x25519_agree(const C25519Key *my_private, const C25519Key *peer_public,
                 uint8_t *secret, size_t secret_cap, size_t *secret_len);

#endif /* CRYPTOLIB_CURVE25519_H */
