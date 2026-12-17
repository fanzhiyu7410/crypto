#ifndef CRYPTOLIB_CIPHER_INTERNAL_H
#define CRYPTOLIB_CIPHER_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "cryptolib.h"
#include "symmetric/gcm_hw.h"

#define AES_MAX_ROUND_KEYS 60
#define AES_BLOCK_SIZE 16

typedef struct {
    uint8_t rk[AES_MAX_ROUND_KEYS * 4];     /* 加密轮密钥 */
    uint8_t rk_dec[AES_MAX_ROUND_KEYS * 4]; /* AES-NI 解密轮密钥（含 IMC） */
    int rounds;
    int use_aesni;   /* x86 AES-NI */
    int use_arm_aes; /* ARMv8 Crypto AES */
} AesCtx;

typedef struct {
    uint32_t rk[32];
    uint32_t rk_dec[32];
} Sm4Ctx;

typedef struct {
    size_t block_size;
    void (*encrypt_block)(const void *ctx, const uint8_t *in, uint8_t *out);
    void (*decrypt_block)(const void *ctx, const uint8_t *in, uint8_t *out);
    /* 可选批量接口；NULL 表示仅有单块路径 */
    void (*encrypt_blocks)(const void *ctx, const uint8_t *in, uint8_t *out,
                           size_t nblocks);
    void (*decrypt_blocks)(const void *ctx, const uint8_t *in, uint8_t *out,
                           size_t nblocks);
} BlockCipherVTable;

extern const BlockCipherVTable aes_vtable;
extern const BlockCipherVTable sm4_vtable;

void aes_set_key(AesCtx *ctx, const uint8_t *key, size_t key_len);
void sm4_set_key(Sm4Ctx *ctx, const uint8_t *key);
/* CBC：IV 留在调用方缓冲里并就地更新。加密走单块快路径，解密按批。 */
void sm4_cbc_encrypt_blocks(const Sm4Ctx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks);
void sm4_cbc_decrypt_blocks(const Sm4Ctx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks);

/* AES-NI / ARMv8 AES：就地 CTR 加密并 XOR；更新 counter。无硬件时回退软路径。 */
int aes_is_ni(const AesCtx *ctx);
int aes_is_arm(const AesCtx *ctx);
void aes_ctr32_xor_blocks(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks);
void aes_ctr_xor_blocks(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks);
void aes_cbc_encrypt_blocks(const AesCtx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks);
void aes_cbc_decrypt_blocks(const AesCtx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks);

/*
 * AES-NI + PCLMUL bulk GCM：一次调用处理 nbytes（建议 128 对齐）。
 * 内部 CTR∥上一窗 GHASH（Karatsuba）。
 */
typedef struct {
    const uint8_t *rk;       /* +0 */
    const uint8_t *in;       /* +8 */
    uint8_t *out;            /* +16 */
    uint8_t *counter;        /* +24 */
    uint64_t *y_hi;          /* +32 */
    uint64_t *y_lo;          /* +40 */
    const uint64_t *pow_hi;  /* +48 */
    const uint64_t *pow_lo;  /* +56 */
    int rounds;              /* +64 */
    int encrypt;             /* +68 */
    const uint8_t *hash_src; /* +72 保留 */
    size_t nbytes;           /* +80 */
} ClAesGcmBlk8;

#if defined(__x86_64__) || defined(_M_X64)
void cl_aesni_gcm_crypt8(ClAesGcmBlk8 *p);
void cl_aesni_ctr32_xor_n(const uint8_t *rk, int rounds, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t nblocks);
void cl_aesni_ctr_xor_n(const uint8_t *rk, int rounds, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nblocks);
#endif

#if defined(__aarch64__)
void cl_aes_gcm_arm64_crypt8(ClAesGcmBlk8 *p);
#endif

size_t cl_gcm_aesni_crypt(const AesCtx *ctx, uint8_t counter[16],
                          const uint8_t *in, uint8_t *out, size_t len,
                          uint64_t *y_hi, uint64_t *y_lo,
                          const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                          const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                          int encrypt);

/* aarch64：CTR32 与 GHASH 同批（密文留 NEON）；不支持返回 0 */
size_t cl_gcm_arm_crypt(const AesCtx *ctx, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t len,
                        uint64_t *y_hi, uint64_t *y_lo,
                        const uint64_t h_pow_hi[CL_GCM_H_POWERS],
                        const uint64_t h_pow_lo[CL_GCM_H_POWERS],
                        int encrypt);

void cipher_ecb_encrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len);
void cipher_ecb_decrypt(const BlockCipherVTable *vt, const void *ctx,
                        uint8_t *buf, size_t len);
void cipher_cbc_encrypt(const BlockCipherVTable *vt, const void *ctx,
                        const uint8_t *iv, uint8_t *buf, size_t len);
void cipher_cbc_decrypt(const BlockCipherVTable *vt, const void *ctx,
                        const uint8_t *iv, uint8_t *buf, size_t len);
void cipher_ctr_crypt(const BlockCipherVTable *vt, const void *ctx,
                      const uint8_t *iv, uint8_t *buf, size_t len);

int cl_pkcs7_pad(uint8_t *buf, size_t len, size_t block, size_t cap,
                 size_t *out_len);
int cl_pkcs7_unpad(uint8_t *buf, size_t len, size_t block, size_t *out_len);

int cl_gcm_encrypt(const BlockCipherVTable *vt, const void *ctx,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *in, size_t in_len,
                   uint8_t *out,
                   uint8_t *tag, size_t tag_len);

int cl_gcm_decrypt(const BlockCipherVTable *vt, const void *ctx,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *in, size_t in_len,
                   uint8_t *out,
                   const uint8_t *tag, size_t tag_len);

/* GCM 流式状态（内部） */
typedef struct {
    const BlockCipherVTable *vt;
    const void *cipher_ctx;
    uint8_t h[16];
    uint8_t j0[16];
    uint8_t ek_j0[16];
    uint8_t counter[16];
    uint8_t stream[256];
    size_t stream_off;
    size_t stream_len;
    uint64_t y_hi, y_lo;
    uint64_t h_hi, h_lo;
    uint64_t h_pow_hi[CL_GCM_H_POWERS];
    uint64_t h_pow_lo[CL_GCM_H_POWERS];
    /* 软 GHASH：32×16 nibble 预表（无 PCLMUL 时） */
    uint64_t h_nib_hi[32][16];
    uint64_t h_nib_lo[32][16];
    uint8_t gbuf[16];
    size_t gbuf_len;
    uint64_t aad_len;
    uint64_t ct_len;
    int aad_done;
    int encrypt;
    int started;
    int use_clmul; /* GHASH 走 PCLMULQDQ（状态为 byte-swap 域） */
} GcmStream;

int cl_gcm_stream_init(GcmStream *gs, const BlockCipherVTable *vt,
                       const void *cipher_ctx,
                       const uint8_t *nonce, size_t nonce_len, int encrypt);
int cl_gcm_stream_aad(GcmStream *gs, const uint8_t *aad, size_t aad_len);
int cl_gcm_stream_update(GcmStream *gs, const uint8_t *in, size_t in_len,
                         uint8_t *out);
int cl_gcm_stream_final_encrypt(GcmStream *gs, uint8_t *tag, size_t tag_len);
int cl_gcm_stream_final_decrypt(GcmStream *gs, const uint8_t *tag,
                                size_t tag_len);

#endif /* CRYPTOLIB_CIPHER_INTERNAL_H */
