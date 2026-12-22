/*
 * SM4：标量 S 盒（真·软）。加速路径：
 *   8/16 块：AVX2/AVX512 GFNI 或 AVX2+AES-NI 向量 S 盒；
 *   单块 / CBC 加密：x64 T 表（本机快于 XMM GFNI）；
 *   CBC 解密：批量向量解密后再按密文链异或。
 * 无 SM4-NI。soft_forced 走标量。
 */
#include "symmetric/sm4_hw.h"
#include "symmetric/cipher_internal.h"
#include "common/common.h"
#include "common/cpu.h"
#include "common/mem.h"
#include "common/once.h"

#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#endif
#if defined(__aarch64__)
#include <arm_neon.h>
#endif

static const uint8_t SM4_SBOX[256] = {
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2,
    0x28, 0xfb, 0x2c, 0x05, 0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3,
    0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99, 0x9c, 0x42, 0x50, 0xf4,
    0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa,
    0x75, 0x8f, 0x3f, 0xa6, 0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba,
    0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8, 0x68, 0x6b, 0x81, 0xb2,
    0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b,
    0x01, 0x21, 0x78, 0x87, 0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52,
    0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e, 0xea, 0xbf, 0x8a, 0xd2,
    0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30,
    0xf5, 0x8c, 0xb1, 0xe3, 0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60,
    0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f, 0xd5, 0xdb, 0x37, 0x45,
    0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41,
    0x1f, 0x10, 0x5a, 0xd8, 0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd,
    0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0, 0x89, 0x69, 0x97, 0x4a,
    0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e,
    0xd7, 0xcb, 0x39, 0x48
};

static uint32_t sm4_l_word(uint32_t b)
{
    return b ^ cl_rotl32(b, 2) ^ cl_rotl32(b, 10) ^ cl_rotl32(b, 18) ^
           cl_rotl32(b, 24);
}

CL_INLINE uint32_t sm4_tau_l(uint32_t x)
{
    uint32_t t =
        ((uint32_t)SM4_SBOX[(x >> 24) & 0xff] << 24) |
        ((uint32_t)SM4_SBOX[(x >> 16) & 0xff] << 16) |
        ((uint32_t)SM4_SBOX[(x >> 8) & 0xff] << 8) |
        (uint32_t)SM4_SBOX[x & 0xff];
    return sm4_l_word(t);
}

#if !(defined(__x86_64__) || defined(_M_X64))
static uint32_t SM4_T0[256];
static uint32_t SM4_T1[256];
static uint32_t SM4_T2[256];
static uint32_t SM4_T3[256];
static ClOnce g_tables_once;

static void sm4_init_tables(void)
{
    int i;

    if (!cl_once_begin(&g_tables_once))
        return;
    for (i = 0; i < 256; i++) {
        uint32_t s = SM4_SBOX[i];
        SM4_T0[i] = sm4_l_word(s << 24);
        SM4_T1[i] = sm4_l_word(s << 16);
        SM4_T2[i] = sm4_l_word(s << 8);
        SM4_T3[i] = sm4_l_word(s);
    }
    cl_once_end(&g_tables_once, 1);
}

CL_INLINE uint32_t sm4_t_fn(uint32_t x)
{
    return SM4_T0[(x >> 24) & 0xff] ^ SM4_T1[(x >> 16) & 0xff] ^
           SM4_T2[(x >> 8) & 0xff] ^ SM4_T3[x & 0xff];
}
#endif

static void sm4_crypt1_scalar(const uint32_t rk[32], const uint8_t in[16],
                              uint8_t out[16])
{
    uint32_t x0, x1, x2, x3;
    int i;

    x0 = cl_load_be32(in);
    x1 = cl_load_be32(in + 4);
    x2 = cl_load_be32(in + 8);
    x3 = cl_load_be32(in + 12);

    for (i = 0; i < 32; i++) {
        uint32_t v = x0 ^ sm4_tau_l(x1 ^ x2 ^ x3 ^ rk[i]);
        x0 = x1;
        x1 = x2;
        x2 = x3;
        x3 = v;
    }

    cl_store_be32(out, x3);
    cl_store_be32(out + 4, x2);
    cl_store_be32(out + 8, x1);
    cl_store_be32(out + 12, x0);
}

#if !(defined(__x86_64__) || defined(_M_X64))
/* 四轮一组就地换名，不做 x0..x3 轮转赋值 */
static void sm4_crypt1_ttable(const uint32_t rk[32], const uint8_t in[16],
                              uint8_t out[16])
{
    uint32_t x0 = cl_load_be32(in);
    uint32_t x1 = cl_load_be32(in + 4);
    uint32_t x2 = cl_load_be32(in + 8);
    uint32_t x3 = cl_load_be32(in + 12);
    const uint32_t *end = rk + 32;

    for (; rk != end; rk += 4) {
        uint32_t t = x2 ^ x3; /* 相邻两轮共用 */

        x0 ^= sm4_t_fn(x1 ^ t ^ rk[0]);
        x1 ^= sm4_t_fn(x0 ^ t ^ rk[1]);
        t = x0 ^ x1;
        x2 ^= sm4_t_fn(x3 ^ t ^ rk[2]);
        x3 ^= sm4_t_fn(x2 ^ t ^ rk[3]);
    }

    cl_store_be32(out, x3);
    cl_store_be32(out + 4, x2);
    cl_store_be32(out + 8, x1);
    cl_store_be32(out + 12, x0);
}

/* 非 x64：C T 表 4/8 路 */
static void sm4_crypt4(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    uint32_t x0[4], x1[4], x2[4], x3[4];
    int i, b;

    for (b = 0; b < 4; b++) {
        x0[b] = cl_load_be32(in + b * 16);
        x1[b] = cl_load_be32(in + b * 16 + 4);
        x2[b] = cl_load_be32(in + b * 16 + 8);
        x3[b] = cl_load_be32(in + b * 16 + 12);
    }
    for (i = 0; i < 32; i++) {
        uint32_t r = rk[i];
        for (b = 0; b < 4; b++) {
            uint32_t v = x0[b] ^ sm4_t_fn(x1[b] ^ x2[b] ^ x3[b] ^ r);
            x0[b] = x1[b];
            x1[b] = x2[b];
            x2[b] = x3[b];
            x3[b] = v;
        }
    }
    for (b = 0; b < 4; b++) {
        cl_store_be32(out + b * 16, x3[b]);
        cl_store_be32(out + b * 16 + 4, x2[b]);
        cl_store_be32(out + b * 16 + 8, x1[b]);
        cl_store_be32(out + b * 16 + 12, x0[b]);
    }
}

static void sm4_crypt8(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    uint32_t x0[8], x1[8], x2[8], x3[8];
    int i, b;

    for (b = 0; b < 8; b++) {
        x0[b] = cl_load_be32(in + b * 16);
        x1[b] = cl_load_be32(in + b * 16 + 4);
        x2[b] = cl_load_be32(in + b * 16 + 8);
        x3[b] = cl_load_be32(in + b * 16 + 12);
    }
    /* 内层 8 路全展开：隐藏 T 表加载延迟 */
    for (i = 0; i < 32; i++) {
        uint32_t r = rk[i];
        uint32_t v0 = x0[0] ^ sm4_t_fn(x1[0] ^ x2[0] ^ x3[0] ^ r);
        uint32_t v1 = x0[1] ^ sm4_t_fn(x1[1] ^ x2[1] ^ x3[1] ^ r);
        uint32_t v2 = x0[2] ^ sm4_t_fn(x1[2] ^ x2[2] ^ x3[2] ^ r);
        uint32_t v3 = x0[3] ^ sm4_t_fn(x1[3] ^ x2[3] ^ x3[3] ^ r);
        uint32_t v4 = x0[4] ^ sm4_t_fn(x1[4] ^ x2[4] ^ x3[4] ^ r);
        uint32_t v5 = x0[5] ^ sm4_t_fn(x1[5] ^ x2[5] ^ x3[5] ^ r);
        uint32_t v6 = x0[6] ^ sm4_t_fn(x1[6] ^ x2[6] ^ x3[6] ^ r);
        uint32_t v7 = x0[7] ^ sm4_t_fn(x1[7] ^ x2[7] ^ x3[7] ^ r);
        x0[0] = x1[0]; x1[0] = x2[0]; x2[0] = x3[0]; x3[0] = v0;
        x0[1] = x1[1]; x1[1] = x2[1]; x2[1] = x3[1]; x3[1] = v1;
        x0[2] = x1[2]; x1[2] = x2[2]; x2[2] = x3[2]; x3[2] = v2;
        x0[3] = x1[3]; x1[3] = x2[3]; x2[3] = x3[3]; x3[3] = v3;
        x0[4] = x1[4]; x1[4] = x2[4]; x2[4] = x3[4]; x3[4] = v4;
        x0[5] = x1[5]; x1[5] = x2[5]; x2[5] = x3[5]; x3[5] = v5;
        x0[6] = x1[6]; x1[6] = x2[6]; x2[6] = x3[6]; x3[6] = v6;
        x0[7] = x1[7]; x1[7] = x2[7]; x2[7] = x3[7]; x3[7] = v7;
    }
    for (b = 0; b < 8; b++) {
        cl_store_be32(out + b * 16, x3[b]);
        cl_store_be32(out + b * 16 + 4, x2[b]);
        cl_store_be32(out + b * 16 + 8, x1[b]);
        cl_store_be32(out + b * 16 + 12, x0[b]);
    }
}

#endif /* !x86_64 */

#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
static int sm4_use_gfni512(void)
{
    uint32_t f = cl_cpu_features();
    return (f & CL_CPU_AVX512) && (f & CL_CPU_AVX512BW) && (f & CL_CPU_GFNI);
}

static int sm4_use_gfni(void)
{
    uint32_t f = cl_cpu_features();
    return (f & CL_CPU_AVX2) && (f & CL_CPU_GFNI);
}

static int sm4_use_aesni(void)
{
    uint32_t f = cl_cpu_features();
    return (f & CL_CPU_AVX2) && (f & CL_CPU_AESNI);
}
#endif

int cl_sm4_hw_available(void)
{
    /* 无 SM4 ISA；向量 S 盒或 T 表视为加速（bench soft_forced 时关闭） */
    return !cl_cpu_soft_forced();
}

const char *cl_sm4_accel_name(void)
{
#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (!cl_cpu_soft_forced()) {
        if (sm4_use_gfni512())
            return "avx512-gfni";
        if (sm4_use_gfni())
            return "avx2-gfni";
        if (sm4_use_aesni())
            return "avx2-aesni";
    }
#endif
#if defined(__x86_64__) || defined(_M_X64)
    return cl_cpu_soft_forced() ? "scalar" : "x64-ttable";
#else
    if (cl_cpu_soft_forced())
        return "scalar";
#if defined(__aarch64__)
    if (cl_sm4_neon_available())
        return "neon-aes";
    return "neon-ttable";
#else
    return "ttable";
#endif
#endif
}

/*
 * 单块：本机实测 T 表快于 XMM GFNI/AES-NI（S 盒两条 affine 延迟压过 L1 查表）。
 * CBC 加密与 n=1/尾块走 T 表；8/16 块并行仍用向量 S 盒。
 */
#if defined(__x86_64__) || defined(_M_X64)
static void sm4_crypt1_fast(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    cl_sm4_crypt1_asm(rk, in, out);
}
#else
static void sm4_crypt1_fast(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    sm4_init_tables();
    sm4_crypt1_ttable(rk, in, out);
}
#endif

void cl_sm4_crypt_blocks(const uint32_t rk[32], const uint8_t *in, uint8_t *out,
                         size_t nblocks)
{
    size_t i = 0;

    if (cl_cpu_soft_forced()) {
        for (; i < nblocks; i++)
            sm4_crypt1_scalar(rk, in + i * 16, out + i * 16);
        return;
    }
    if (nblocks == 1) {
        sm4_crypt1_fast(rk, in, out);
        return;
    }

#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
    if (sm4_use_gfni512()) {
        while (i + 16u <= nblocks) {
            cl_sm4_crypt16_gfni512(rk, in + i * 16, out + i * 16);
            i += 16u;
        }
    } else if (sm4_use_gfni()) {
        while (i + 16u <= nblocks) {
            cl_sm4_crypt16_gfni(rk, in + i * 16, out + i * 16);
            i += 16u;
        }
    }
    if (sm4_use_gfni()) {
        while (i + 8u <= nblocks) {
            cl_sm4_crypt8_gfni(rk, in + i * 16, out + i * 16);
            i += 8u;
        }
    } else if (sm4_use_aesni()) {
        while (i + 16u <= nblocks) {
            cl_sm4_crypt16_aesni(rk, in + i * 16, out + i * 16);
            i += 16u;
        }
        while (i + 8u <= nblocks) {
            cl_sm4_crypt8_aesni(rk, in + i * 16, out + i * 16);
            i += 8u;
        }
    }
#endif

#if defined(__x86_64__) || defined(_M_X64)
    while (i + 8u <= nblocks) {
        cl_sm4_crypt8_asm(rk, in + i * 16, out + i * 16);
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        cl_sm4_crypt4_asm(rk, in + i * 16, out + i * 16);
        i += 4u;
    }
    while (i < nblocks) {
        sm4_crypt1_fast(rk, in + i * 16, out + i * 16);
        i++;
    }
#else
    sm4_init_tables();
#if defined(__aarch64__)
    if (cl_sm4_neon_available()) {
        /* 16 块优先，8/4 块退化；尾块仍走 T 表 */
        while (i + 16u <= nblocks) {
            cl_sm4_crypt16_neon(rk, in + i * 16, out + i * 16);
            i += 16u;
        }
        while (i + 8u <= nblocks) {
            cl_sm4_crypt8_neon(rk, in + i * 16, out + i * 16);
            i += 8u;
        }
        while (i + 4u <= nblocks) {
            cl_sm4_crypt4_neon(rk, in + i * 16, out + i * 16);
            i += 4u;
        }
        for (; i < nblocks; i++)
            sm4_crypt1_ttable(rk, in + i * 16, out + i * 16);
        return;
    }
#endif
    /* 8 路最稳：16 路在 Cortex-A75 上寄存器压力过大反而更慢 */
    while (i + 8u <= nblocks) {
        sm4_crypt8(rk, in + i * 16, out + i * 16);
        i += 8u;
    }
    while (i + 4u <= nblocks) {
        sm4_crypt4(rk, in + i * 16, out + i * 16);
        i += 4u;
    }
    for (; i < nblocks; i++)
        sm4_crypt1_ttable(rk, in + i * 16, out + i * 16);
#endif
}

static void sm4_xor16(uint8_t *d, const uint8_t *s)
{
    size_t i;
    for (i = 0; i < 16; i++)
        d[i] = (uint8_t)(d[i] ^ s[i]);
}

void sm4_cbc_encrypt_blocks(const Sm4Ctx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks)
{
    const uint32_t *rk = ctx->rk;
    size_t i;

    if (nblocks == 0)
        return;

    /*
     * 软路径仍逐块进 crypt_blocks（标量 S 盒）。
     * x64 上 CBC 用 T 表单块：S 盒和线性层合成一次查表，短于
     * XMM GFNI（两条仿射约 6 拍，再加 vprold 线性层）。
     * 链接值留在 xmm，省掉每块虚函数和 CPU 特性判断。
     */
    if (cl_cpu_soft_forced()) {
        for (i = 0; i < nblocks; i++) {
            uint8_t tmp[16];
            size_t j;
            for (j = 0; j < 16; j++)
                tmp[j] = (uint8_t)(in[i * 16u + j] ^ iv[j]);
            cl_sm4_crypt_blocks(rk, tmp, out + i * 16u, 1);
            memcpy(iv, out + i * 16u, 16);
        }
        return;
    }

#if defined(__x86_64__) || defined(_M_X64)
    {
        __m128i cv = _mm_loadu_si128((const __m128i *)(const void *)iv);
        for (i = 0; i < nblocks; i++) {
            __m128i p = _mm_xor_si128(
                _mm_loadu_si128((const __m128i *)(const void *)(in + i * 16u)),
                cv);
            uint8_t tmp[16];
            _mm_storeu_si128((__m128i *)(void *)tmp, p);
            cl_sm4_crypt1_asm(rk, tmp, out + i * 16u);
            cv = _mm_loadu_si128((const __m128i *)(const void *)(out + i * 16u));
        }
        _mm_storeu_si128((__m128i *)(void *)iv, cv);
    }
#elif defined(__aarch64__)
    {
        uint8x16_t cv = vld1q_u8(iv);

        sm4_init_tables();
        for (i = 0; i < nblocks; i++) {
            uint8_t tmp[16];

            vst1q_u8(tmp, veorq_u8(vld1q_u8(in + i * 16u), cv));
            sm4_crypt1_ttable(rk, tmp, out + i * 16u);
            cv = vld1q_u8(out + i * 16u);
        }
        vst1q_u8(iv, cv);
    }
#else
    for (i = 0; i < nblocks; i++) {
        uint8_t tmp[16];
        size_t j;

        for (j = 0; j < 16; j++)
            tmp[j] = (uint8_t)(in[i * 16u + j] ^ iv[j]);
        cl_sm4_crypt_blocks(rk, tmp, out + i * 16u, 1);
        memcpy(iv, out + i * 16u, 16);
    }
#endif
}

void sm4_cbc_decrypt_blocks(const Sm4Ctx *ctx, uint8_t iv[16],
                            const uint8_t *in, uint8_t *out, size_t nblocks)
{
    const uint32_t *rk = ctx->rk_dec;
    uint8_t chain[16];
    size_t off;

    if (nblocks == 0)
        return;
    memcpy(chain, iv, 16);

    if (in != out) {
        size_t b;
        cl_sm4_crypt_blocks(rk, in, out, nblocks);
        sm4_xor16(out, chain);
        for (b = 1; b < nblocks; b++)
            sm4_xor16(out + b * 16u, in + (b - 1) * 16u);
        memcpy(iv, in + (nblocks - 1) * 16u, 16);
        cl_secure_zero(chain, sizeof(chain));
        return;
    }

    for (off = 0; off < nblocks;) {
        size_t n = nblocks - off;
        uint8_t ct[256];
        size_t b;
        if (n > 16u)
            n = 16u;
        memcpy(ct, in + off * 16u, n * 16u);
        cl_sm4_crypt_blocks(rk, ct, out + off * 16u, n);
        sm4_xor16(out + off * 16u, chain);
        for (b = 1; b < n; b++)
            sm4_xor16(out + (off + b) * 16u, ct + (b - 1) * 16u);
        memcpy(chain, ct + (n - 1) * 16u, 16);
        cl_secure_zero(ct, sizeof(ct));
        off += n;
    }
    memcpy(iv, chain, 16);
    cl_secure_zero(chain, sizeof(chain));
}
