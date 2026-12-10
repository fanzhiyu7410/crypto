#ifndef CRYPTOLIB_RSA_H
#define CRYPTOLIB_RSA_H

#include <stddef.h>
#include <stdint.h>

#include "cryptolib.h"
#include "bignum/bignum.h"

typedef struct {
    Bn n;        /* 模数 */
    Bn e;        /* 公钥指数 */
    Bn d;        /* 私钥指数 */
    Bn p, q;     /* 两个素数 */
    Bn dp, dq;   /* d mod (p-1), d mod (q-1) */
    Bn qinv;     /* q^{-1} mod p */
    Mont mont_n; /* 公钥模幂缓存 */
    Mont mont_p; /* CRT 半模 */
    Mont mont_q;
    Bn qinv_mont;      /* qinv 的 Montgomery 形式（mod p） */
    Bn twok_mod_p;     /* 2^{32·limbs(p)} mod p */
    Bn twok_mod_q;
    Bn twok_mod_p_mont;
    Bn twok_mod_q_mont;
    int mont_n_ready;
    int mont_pq_ready;
    uint32_t bits;
    int has_private;
} RsaKey;

size_t rsa_modulus_bytes(const RsaKey *key);

int rsa_generate(RsaKey *key, uint32_t bits);
void rsa_key_clear(RsaKey *key);
int rsa_fill_crt(RsaKey *key);
/* 初始化/刷新 Mont 缓存（import / generate 后调用） */
int rsa_prepare_mont(RsaKey *key);

int rsa_public_raw(const RsaKey *key, const uint8_t *in, size_t in_len,
                   uint8_t *out, size_t out_cap, size_t *out_len);
int rsa_private_raw(const RsaKey *key, const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len);

int rsa_sign_msg(const RsaKey *key, SignatureScheme scheme,
                 DigestAlgorithm digest, uint32_t salt_len,
                 const uint8_t *msg, size_t msg_len,
                 uint8_t *sig, size_t sig_cap, size_t *sig_len);
int rsa_verify_msg(const RsaKey *key, SignatureScheme scheme,
                   DigestAlgorithm digest, uint32_t salt_len,
                   const uint8_t *msg, size_t msg_len,
                   const uint8_t *sig, size_t sig_len);

int rsa_encrypt_msg(const RsaKey *key, AsymmetricPadding padding,
                    DigestAlgorithm oaep_digest,
                    const uint8_t *label, size_t label_len,
                    const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len);
int rsa_decrypt_msg(const RsaKey *key, AsymmetricPadding padding,
                    DigestAlgorithm oaep_digest,
                    const uint8_t *label, size_t label_len,
                    const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_cap, size_t *out_len);

/* 原始分量导入/导出 (无 ASN.1) */
int rsa_import_blob(const CryptoRsaKeyBlob *blob, RsaKey *key);
int rsa_export_blob(const RsaKey *key, int is_private, CryptoRsaKeyBlob *blob);

#endif /* CRYPTOLIB_RSA_H */
