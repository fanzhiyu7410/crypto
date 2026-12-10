/*
 * cryptolib - 纯 C 实现的密码算法库
 *
 * 设计要点:
 *   - 每类算法只暴露一个入口函数, 内部使用 init/update/final 三段式实现;
 *   - 外部通过枚举选择算法, 通过参数结构体设置尺寸、模式、填充等细节;
 *   - 同一算法族共享一份内核实现, 枚举只是"预设参数集";
 *   - 不做全局状态, 所有函数可重入, 线程安全由调用方保证;
 *   - 所有接口返回 CryptoStatus, 成功为 CryptoOK(0), 失败为负值。
 *
 * 典型用法:
 *     uint8_t md[32];
 *     size_t md_len;
 *     crypto_digest(DigestSHA256, data, data_len, md, sizeof(md), &md_len);
 */
#ifndef CRYPTOLIB_H
#define CRYPTOLIB_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CRYPTOLIB_VERSION_MAJOR 0
#define CRYPTOLIB_VERSION_MINOR 3
#define CRYPTOLIB_VERSION_PATCH 0
#define CRYPTOLIB_VERSION_STRING "0.3.0"

/* ------------------------------------------------------------------------- */
/* 状态码                                                                     */
/* ------------------------------------------------------------------------- */

typedef enum {
    CryptoOK             = 0,   /* 成功 */
    CryptoErrParam       = -1,  /* 参数非法 (空指针、非法枚举、非法长度) */
    CryptoErrSize        = -2,  /* 输出缓冲区不足或长度不合法 */
    CryptoErrAlgo        = -3,  /* 当前算法不支持该操作 */
    CryptoErrPadding     = -4,  /* 填充格式错误 */
    CryptoErrAuth        = -5,  /* 认证失败 (GCM tag 不匹配 / 验签失败) */
    CryptoErrKey         = -6,  /* 密钥非法 (类型不匹配、密钥损坏) */
    CryptoErrFormat      = -7,  /* 数据格式错误 (PEM/DER 解析失败) */
    CryptoErrRandom      = -8,  /* 随机数发生器失败 */
    CryptoErrInternal    = -9,  /* 内部错误 (不应出现) */
    CryptoErrNotSupported= -10, /* 功能未实现 */
    CryptoErrBuffer      = -11  /* 消息过长 / 缓冲区溢出 */
} CryptoStatus;

/* 返回状态码的可读文本, 永不返回 NULL */
const char *crypto_status_string(int status);

/* 返回库版本字符串, 如 "0.1.0" */
const char *crypto_version(void);

/* ------------------------------------------------------------------------- */
/* 哈希摘要                                                                   */
/* ------------------------------------------------------------------------- */

typedef enum {
    DigestNone      = 0,
    DigestMD5       = 1,   /* 16 字节, 64 字节块, 已不安全, 仅为兼容性保留 */
    DigestSHA1      = 2,   /* 20 字节, 64 字节块, 已不安全, 仅为兼容性保留 */
    DigestSHA224    = 3,   /* 28 字节, 64 字节块 */
    DigestSHA256    = 4,   /* 32 字节, 64 字节块 */
    DigestSHA384    = 5,   /* 48 字节, 128 字节块 */
    DigestSHA512    = 6,   /* 64 字节, 128 字节块 */
    DigestSHA512_224= 7,   /* 28 字节, 128 字节块 */
    DigestSHA512_256= 8,   /* 32 字节, 128 字节块 */
    DigestSHA3_224  = 9,   /* 28 字节 */
    DigestSHA3_256  = 10,  /* 32 字节 */
    DigestSHA3_384  = 11,  /* 48 字节 */
    DigestSHA3_512  = 12,  /* 64 字节 */
    DigestSM3       = 13,  /* 32 字节, 64 字节块, GB/T 32905-2016 */
    DigestAlgorithmMax
} DigestAlgorithm;

/* 摘要输出长度(字节), 非法算法返回 0 */
size_t crypto_digest_size(DigestAlgorithm algorithm);

/* 摘要内部块长度(字节), 非法算法返回 0 */
size_t crypto_digest_block_size(DigestAlgorithm algorithm);

/*
 * 一次性摘要。
 *   algorithm : 摘要算法
 *   data      : 输入数据, data_len 为 0 时允许为 NULL
 *   out       : 输出缓冲区
 *   out_cap   : 输出缓冲区大小; 小于标准摘要长度时按标准左截断
 *   out_len   : 实际输出长度, 可为 NULL
 */
int crypto_digest(DigestAlgorithm algorithm,
                  const void *data, size_t data_len,
                  void *out, size_t out_cap, size_t *out_len);

/* 流式摘要：init → update* → final；final 后须 free；未 final 也可 free */
typedef struct CryptoDigest CryptoDigest;
int  crypto_digest_init(CryptoDigest **ctx, DigestAlgorithm algorithm);
int  crypto_digest_update(CryptoDigest *ctx, const void *data, size_t len);
int  crypto_digest_final(CryptoDigest *ctx, void *out, size_t out_cap,
                         size_t *out_len);
void crypto_digest_free(CryptoDigest *ctx);

/*
 * HMAC (RFC 2104)。
 * key 长度不受摘要块大小限制, 内部按规范处理。
 */
int crypto_hmac(DigestAlgorithm algorithm,
                const void *key, size_t key_len,
                const void *data, size_t data_len,
                void *out, size_t out_cap, size_t *out_len);

typedef struct CryptoHmac CryptoHmac;
int  crypto_hmac_init(CryptoHmac **ctx, DigestAlgorithm algorithm,
                      const void *key, size_t key_len);
int  crypto_hmac_update(CryptoHmac *ctx, const void *data, size_t len);
int  crypto_hmac_final(CryptoHmac *ctx, void *out, size_t out_cap,
                       size_t *out_len);
void crypto_hmac_free(CryptoHmac *ctx);

/* PBKDF2-HMAC (RFC 8018), iterations 必须 >= 1 */
int crypto_pbkdf2(DigestAlgorithm algorithm,
                  const void *password, size_t password_len,
                  const void *salt, size_t salt_len,
                  uint32_t iterations,
                  void *out, size_t out_len);

/* HKDF (RFC 5869), salt/info 可为 NULL */
int crypto_hkdf(DigestAlgorithm algorithm,
                const void *ikm, size_t ikm_len,
                const void *salt, size_t salt_len,
                const void *info, size_t info_len,
                void *out, size_t out_len);

/* ------------------------------------------------------------------------- */
/* 对称加密                                                                   */
/* ------------------------------------------------------------------------- */

typedef enum {
    SymmetricNone  = 0,
    SymmetricAES128= 1,   /* 16 字节密钥, 16 字节块 */
    SymmetricAES192= 2,   /* 24 字节密钥, 16 字节块 */
    SymmetricAES256= 3,   /* 32 字节密钥, 16 字节块 */
    SymmetricSM4   = 4,   /* 16 字节密钥, 16 字节块, GB/T 32907-2016 */
    SymmetricAlgorithmMax
} SymmetricAlgorithm;

typedef enum {
    CipherModeECB = 1,
    CipherModeCBC = 2,
    CipherModeCTR = 3,
    CipherModeGCM = 4
} CipherMode;

typedef enum {
    PaddingNone  = 0,
    PaddingPKCS7 = 1   /* 默认, ECB/CBC 使用; CTR/GCM 不需要填充 */
} PaddingMode;

typedef struct {
    CipherMode   mode;        /* 默认 ECB */
    PaddingMode  padding;     /* 默认 PKCS7 */
    const uint8_t *iv;        /* CBC/CTR: 块大小字节; GCM: 12 字节 nonce 推荐 */
    size_t       iv_len;
    const uint8_t *aad;       /* 仅 GCM */
    size_t       aad_len;
} CipherParams;

/* 算法标准块长度(字节) / 标准密钥长度(字节)；由枚举决定 */
size_t crypto_cipher_block_size(SymmetricAlgorithm algorithm);
size_t crypto_cipher_key_size(SymmetricAlgorithm algorithm);

/* 参数默认值: ECB + PKCS7 */
void crypto_cipher_params_init(CipherParams *params);

/*
 * 对称加密。GCM 模式下 tag 为输出参数(tag_cap 至少 16, tag_len 返回实际值),
 * 其余模式 tag 相关参数应为 NULL/0。
 *   in_len   : 明文长度; ECB/CBC 带 PKCS7 时任意长度
 *   out_cap  : 至少 in_len + 块大小 (带填充时)
 *   out_len  : 实际密文长度, 可为 NULL
 */
int crypto_cipher_encrypt(SymmetricAlgorithm algorithm,
                          const CipherParams *params,
                          const void *key, size_t key_len,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len,
                          uint8_t *tag, size_t tag_cap, size_t *tag_len);

/*
 * 对称解密。GCM 模式下 tag/tag_len 为输入, 认证失败返回 CryptoErrAuth
 * (此时不保证 out 内容被清零, 调用方应视为不可信)。
 */
int crypto_cipher_decrypt(SymmetricAlgorithm algorithm,
                          const CipherParams *params,
                          const void *key, size_t key_len,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len,
                          const uint8_t *tag, size_t tag_len);

/*
 * 流式对称加解密。
 *   encrypt : 非 0 加密, 0 解密
 *   init 时复制 IV；GCM 可在 init 经 params 传入全部 AAD，或随后
 *   crypto_cipher_update_aad（须在首次 update 数据之前）。
 *   update 可多次；final 一次。PKCS7 仅在 final 处理。
 *   GCM 加密：final 写出 tag；解密：final 校验 tag（tag/tag_len 为输入）。
 */
typedef struct CryptoCipher CryptoCipher;
int  crypto_cipher_init(CryptoCipher **ctx,
                        SymmetricAlgorithm algorithm,
                        const CipherParams *params,
                        const void *key, size_t key_len,
                        int encrypt);
int  crypto_cipher_update_aad(CryptoCipher *ctx,
                              const void *aad, size_t aad_len);
int  crypto_cipher_update(CryptoCipher *ctx,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len);
int  crypto_cipher_final(CryptoCipher *ctx,
                         void *out, size_t out_cap, size_t *out_len,
                         uint8_t *tag, size_t tag_cap_or_len, size_t *tag_len);
void crypto_cipher_free(CryptoCipher *ctx);

/* ------------------------------------------------------------------------- */
/* 非对称加密 / 签名 / 密钥协商                                                */
/* ------------------------------------------------------------------------- */

typedef enum {
    AsymmetricNone    = 0,
    AsymmetricRSA1024 = 1,
    AsymmetricRSA2048 = 2,
    AsymmetricRSA3072 = 3,
    AsymmetricRSA4096 = 4,
    AsymmetricECC256  = 5,   /* secp256r1 / NIST P-256 */
    AsymmetricECC384  = 6,   /* secp384r1 / NIST P-384 */
    AsymmetricECC512  = 7,   /* secp521r1 / NIST P-521 (521 位, 习惯称 512 档) */
    AsymmetricSM2     = 8,   /* sm2p256v1, GB/T 32918 */
    AsymmetricEd25519 = 9,   /* Ed25519 签名, RFC 8032 */
    AsymmetricX25519  = 10,  /* X25519 密钥协商, RFC 7748 */
    AsymmetricAlgorithmMax
} AsymmetricAlgorithm;

/* 不透明密钥对象, 由库分配和释放 */
typedef struct CryptoKey CryptoKey;

/* RSA 原始分量最大字节数 (4096 bit) */
#define CRYPTO_RSA_MAX_BYTES 512

/*
 * RSA 密钥原始分量 (大端无符号幅值)。
 * 本库不做 ASN.1/PEM; 集成方自行编排 PKCS#1/#8/SPKI 等格式。
 * 公钥只需 n、e; 私钥另需 d, 且建议提供 p/q/dp/dq/qinv 以启用 CRT。
 */
typedef struct {
    uint8_t n[CRYPTO_RSA_MAX_BYTES];
    size_t  n_len;
    uint8_t e[CRYPTO_RSA_MAX_BYTES];
    size_t  e_len;
    uint8_t d[CRYPTO_RSA_MAX_BYTES];
    size_t  d_len;
    uint8_t p[CRYPTO_RSA_MAX_BYTES];
    size_t  p_len;
    uint8_t q[CRYPTO_RSA_MAX_BYTES];
    size_t  q_len;
    uint8_t dp[CRYPTO_RSA_MAX_BYTES];
    size_t  dp_len;
    uint8_t dq[CRYPTO_RSA_MAX_BYTES];
    size_t  dq_len;
    uint8_t qinv[CRYPTO_RSA_MAX_BYTES];
    size_t  qinv_len;
    int     has_private;
} CryptoRsaKeyBlob;

/*
 * 生成密钥对。
 *   algorithm : 算法
 *   bits      : 0 = 使用枚举默认值; RSA 可显式指定 2048/3072/4096;
 *               ECC/SM2/Ed25519/X25519 必须为 0 或与曲线匹配的位数
 *   key_out   : 输出密钥对象, 失败时不修改
 */
int crypto_key_generate(AsymmetricAlgorithm algorithm, uint32_t bits,
                        CryptoKey **key_out);

/* 从原始分量导入 RSA 密钥 */
int crypto_key_import_rsa(const CryptoRsaKeyBlob *blob, CryptoKey **key_out);

/*
 * 导出 RSA 原始分量。
 * is_private 非 0 时导出私钥分量; 对象无私钥时返回 CryptoErrKey。
 */
int crypto_key_export_rsa(const CryptoKey *key, int is_private,
                          CryptoRsaKeyBlob *blob_out);

/* ECC 坐标/私钥最大字节数 (P-521 = 66) */
#define CRYPTO_ECC_MAX_BYTES 66

/*
 * ECC / Ed25519 / X25519 原始分量。
 * NIST/SM2: 大端 qx/qy, 私钥 d。
 * Ed25519/X25519: d 为 32 字节种子/私钥, qx 为 32 字节公钥, qy_len = 0。
 */
typedef struct {
    AsymmetricAlgorithm algorithm;
    uint8_t d[CRYPTO_ECC_MAX_BYTES];
    size_t  d_len;
    uint8_t qx[CRYPTO_ECC_MAX_BYTES];
    size_t  qx_len;
    uint8_t qy[CRYPTO_ECC_MAX_BYTES];
    size_t  qy_len;
    int     has_private;
} CryptoEccKeyBlob;

int crypto_key_import_ecc(const CryptoEccKeyBlob *blob, CryptoKey **key_out);
int crypto_key_export_ecc(const CryptoKey *key, int is_private,
                          CryptoEccKeyBlob *blob_out);

void crypto_key_free(CryptoKey *key);
AsymmetricAlgorithm crypto_key_algorithm(const CryptoKey *key);
size_t crypto_key_bits(const CryptoKey *key);

/* 签名方案; 0 = 按密钥类型自动选择 */
typedef enum {
    SignatureAuto    = 0,
    SignaturePKCS1v15= 1,   /* RSA */
    SignaturePSS     = 2,   /* RSA */
    SignatureECDSA   = 3,   /* ECC */
    SignatureSM2     = 4,   /* SM2, 输出定长大端 r||s */
    SignatureEd25519 = 5    /* Ed25519, 64 字节 R||S; 摘要固定 SHA-512 */
} SignatureScheme;

typedef struct {
    DigestAlgorithm  digest;      /* 默认 SHA256; SM2 固定 SM3; Ed25519 固定 SHA512 */
    SignatureScheme  scheme;      /* 默认 Auto */
    uint32_t         salt_len;    /* PSS 盐长度, 0 = 摘要长度 */
    const uint8_t   *user_id;     /* SM2 用户标识, NULL = 默认 "1234567812345678" */
    size_t           user_id_len;
} SignatureParams;

/* 默认值: digest=SHA256, scheme=Auto, salt_len=0, 默认 user_id */
void crypto_signature_params_init(SignatureParams *params);

/*
 * 签名/验签。msg 为原始消息, 摘要由库内部完成。
 * 签名输出: RSA 为定长模数字节; ECDSA/SM2 为定长大端 r||s;
 * Ed25519 为 64 字节 R||S (均不做 DER)。
 */
int crypto_sign(const CryptoKey *key, const SignatureParams *params,
                const void *msg, size_t msg_len,
                void *sig, size_t sig_cap, size_t *sig_len);

/* 验签成功返回 CryptoOK, 失败返回 CryptoErrAuth, 参数问题返回其他负值 */
int crypto_verify(const CryptoKey *key, const SignatureParams *params,
                  const void *msg, size_t msg_len,
                  const void *sig, size_t sig_len);

typedef enum {
    AsymmetricPaddingAuto    = 0,
    AsymmetricPaddingPKCS1v15= 1,   /* RSA */
    AsymmetricPaddingOAEP    = 2,   /* RSA */
    AsymmetricPaddingSM2     = 3    /* SM2, 默认 C1C3C2 输出 */
} AsymmetricPadding;

typedef struct {
    AsymmetricPadding padding;      /* 默认 Auto */
    DigestAlgorithm   oaep_digest;  /* OAEP/MGF1 摘要, 默认 SHA256 */
    const uint8_t    *label;        /* OAEP label, 可为 NULL */
    size_t            label_len;
} AsymmetricEncryptParams;

void crypto_asymmetric_encrypt_params_init(AsymmetricEncryptParams *params);

/* 公钥加密, 输出为定长密文 (RSA: 模长; SM2: 变长) */
int crypto_public_encrypt(const CryptoKey *key,
                          const AsymmetricEncryptParams *params,
                          const void *in, size_t in_len,
                          void *out, size_t out_cap, size_t *out_len);

/* 私钥解密 */
int crypto_private_decrypt(const CryptoKey *key,
                           const AsymmetricEncryptParams *params,
                           const void *in, size_t in_len,
                           void *out, size_t out_cap, size_t *out_len);

/*
 * 密钥协商 (ECDH / SM2 简化 ECDH / X25519), 输出共享秘密。
 * 双方各自用自己的私钥和对方公钥调用一次, 结果应相同。
 * 注意：SM2 走曲线 ECDH（共享点 x），不是 GB/T 32918.3 完整交换；
 * 完整协议见 crypto_sm2_exchange。
 */
int crypto_agree(const CryptoKey *my_private, const CryptoKey *peer_public,
                 void *secret, size_t secret_cap, size_t *secret_len);

/* GB/T 32918.3 SM2 密钥交换（含可选确认字） */
typedef enum {
    Sm2ExchangeInitiator = 1, /* 用户 A */
    Sm2ExchangeResponder = 2  /* 用户 B */
} Sm2ExchangeRole;

typedef struct {
    Sm2ExchangeRole role;
    const uint8_t *self_id; /* NULL = 默认 "1234567812345678" */
    size_t self_id_len;
    const uint8_t *peer_id;
    size_t peer_id_len;
    size_t key_len; /* 派生密钥 K 字节数，须 >= 1 */
} Sm2ExchangeParams;

/* 默认：Initiator、双方默认 user_id、key_len=16 */
void crypto_sm2_exchange_params_init(Sm2ExchangeParams *params);

/*
 * 完整 SM2 密钥交换。调用方提供己方长期/临时私钥与对方长期/临时公钥。
 * confirm_out 非 NULL 时写出己方确认字 32 字节（A→SA，B→SB）；
 * peer_confirm 非 NULL 时校验对方确认字（须 32 字节），失败返回 CryptoErrAuth。
 */
int crypto_sm2_exchange(const Sm2ExchangeParams *params,
                        const CryptoKey *self_static,
                        const CryptoKey *self_ephemeral,
                        const CryptoKey *peer_static,
                        const CryptoKey *peer_ephemeral,
                        void *out_key,
                        uint8_t *confirm_out,
                        const uint8_t *peer_confirm,
                        size_t peer_confirm_len);

/* ------------------------------------------------------------------------- */
/* 随机数                                                                     */
/* ------------------------------------------------------------------------- */

/* 密码学安全随机数; 失败返回 CryptoErrRandom */
int crypto_random(void *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTOLIB_H */
