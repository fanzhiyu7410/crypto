#ifndef CRYPTOLIB_DIGEST_INTERNAL_H
#define CRYPTOLIB_DIGEST_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "cryptolib.h"

#define DIGEST_MAX_BLOCK 168

typedef struct DigestSpec DigestSpec;
typedef struct DigestCtx DigestCtx;

struct DigestSpec {
    size_t block_size;   /* 压缩块长度; SHA-3 为海绵 rate */
    size_t digest_size;  /* 标准输出字节数 */
    void (*init)(DigestCtx *ctx);
    void (*update)(DigestCtx *ctx, const uint8_t *data, size_t len);
    void (*final)(DigestCtx *ctx, uint8_t *out); /* 写满 32/64 字节 */
};

struct DigestCtx {
    const DigestSpec *spec;
    union {
        struct {
            uint32_t h[8];
            uint64_t total;
            uint8_t buf[64];
            size_t pos;
        } h32;
        struct {
            uint64_t h[8];
            uint64_t total;
            uint8_t buf[128];
            size_t pos;
        } h64;
        struct {
            uint32_t h[5];
            uint64_t total;
            uint8_t buf[64];
            size_t pos;
        } h160;
        struct {
            uint32_t h[4];
            uint64_t total;
            uint8_t buf[64];
            size_t pos;
        } h128;
        struct {
            uint64_t s[25];
            uint64_t total;
            uint8_t buf[168];
            size_t pos;
        } keccak;
        struct {
            uint32_t v[8];
            uint64_t total;
            uint8_t buf[64];
            size_t pos;
        } sm3;
    } u;
};

/* 枚举 -> 预设参数, 非法枚举返回 NULL */
const DigestSpec *digest_spec_for(DigestAlgorithm algorithm);

/* 各算法实现 */
void md5_init(DigestCtx *ctx);
void md5_update(DigestCtx *ctx, const uint8_t *data, size_t len);
void md5_final(DigestCtx *ctx, uint8_t *out);

void sha1_init(DigestCtx *ctx);
void sha1_update(DigestCtx *ctx, const uint8_t *data, size_t len);
void sha1_final(DigestCtx *ctx, uint8_t *out);

void sha224_init(DigestCtx *ctx);
void sha256_init(DigestCtx *ctx);
void sha384_init(DigestCtx *ctx);
void sha512_init(DigestCtx *ctx);
void sha512_224_init(DigestCtx *ctx);
void sha512_256_init(DigestCtx *ctx);
void sha256_update(DigestCtx *ctx, const uint8_t *data, size_t len);
void sha256_final(DigestCtx *ctx, uint8_t *out);
/* SHA-NI / ARMv8 SHA2 / BMI2 汇编；都没有则返回 0 */
int cl_sha256_compress_hw(uint32_t h[8], const uint8_t block[64]);
/* 多块硬件路径；返回已处理字节数（64 对齐），未加速返回 0 */
size_t cl_sha256_update_hw(uint32_t h[8], const uint8_t *data, size_t len);
int cl_sha256_arm_available(void);
void cl_sha256_arm_blocks(uint32_t state[8], const uint8_t *data,
                          size_t nblocks);
/* SHA-512：x86-64 BMI2/AVX512；AArch64 asm 或 ARMv8.2-SHA512 ISA；否则返回 0 */
int cl_sha512_compress_hw(uint64_t h[8], const uint8_t block[128]);
size_t cl_sha512_update_hw(uint64_t h[8], const uint8_t *data, size_t len);
void cl_sha512_blocks_avx2(uint64_t state[8], const uint8_t *data, size_t nblocks);
void cl_sha512_blocks_avx512(uint64_t state[8], const uint8_t *data, size_t nblocks);
int cl_sha512_armv8_available(void);
void cl_sha512_armv8_blocks(uint64_t state[8], const uint8_t *data, size_t nblocks);

int cl_keccak_armv8_available(void);
void cl_keccak_f1600_armv8(uint64_t s[25]);

/* 双缓冲：同时哈希两条等长消息（提高 ILP；不加速单流） */
void cl_sha512_mb2(const uint8_t *data0, const uint8_t *data1, size_t len,
                   uint8_t out0[64], uint8_t out1[64]);
/* 4 路 AVX2 SIMD 多缓冲；无 AVX2 时回退为两对 mb2 */
void cl_sha512_mb4(const uint8_t *d0, const uint8_t *d1, const uint8_t *d2,
                   const uint8_t *d3, size_t len, uint8_t out0[64],
                   uint8_t out1[64], uint8_t out2[64], uint8_t out3[64]);
void sha512_update(DigestCtx *ctx, const uint8_t *data, size_t len);
void sha512_final(DigestCtx *ctx, uint8_t *out);

void sha3_224_init(DigestCtx *ctx);
void sha3_256_init(DigestCtx *ctx);
void sha3_384_init(DigestCtx *ctx);
void sha3_512_init(DigestCtx *ctx);
void sha3_update(DigestCtx *ctx, const uint8_t *data, size_t len);
void sha3_final(DigestCtx *ctx, uint8_t *out);

void sm3_init(DigestCtx *ctx);
void sm3_update(DigestCtx *ctx, const uint8_t *data, size_t len);
void sm3_final(DigestCtx *ctx, uint8_t *out);
/* BMI2 汇编压缩；成功返回 1 */
int cl_sm3_compress_hw(uint32_t v[8], const uint8_t block[64]);
/* BMI2 多块；返回已处理字节数，否则 0 */
size_t cl_sm3_update_hw(uint32_t v[8], const uint8_t *data, size_t len);

/* 供 HMAC/KDF 使用的便捷封装: 一次或两段输入 */
void digest_compute(const DigestSpec *spec,
                    const uint8_t *a, size_t a_len,
                    const uint8_t *b, size_t b_len,
                    uint8_t *out);

#endif /* CRYPTOLIB_DIGEST_INTERNAL_H */
