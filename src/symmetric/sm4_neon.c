/*
 * SM4 S 盒的 NEON 实现（aarch64，需 HWCAP_AES / +crypto）。
 *
 * 利用 SM4 S 盒 = A2 o AES_S o A1 的仿射等价（见 tools/gen_sm4_affine.py），
 * 用 vaeseq_u8（含 ShiftRows）+ vqtbl1q_u8 nibble 表实现 S 盒：
 *   u = A1(V)
 *   v = unshift(u)   （抵消 vaeseq 的 ShiftRows）
 *   b = vaeseq_u8(v, 0) = SubBytes(ShiftRows(v)) = SubBytes(u)
 *   c = A2(b)
 * 4 块并行（4 个 t 值拼成 16 字节向量），S 盒一步算完。
 * 线性层 L 逐块用 rotl 实现。
 */
#include "symmetric/sm4_hw.h"
#include "common/cpu.h"

#if defined(__aarch64__)

#include "symmetric/sm4_affine.inc"
#include "common/common.h"

#include <arm_neon.h>

int cl_sm4_neon_available(void)
{
    if (cl_cpu_soft_forced())
        return 0;
    return (cl_cpu_features() & CL_CPU_ARM_AES) ? 1 : 0;
}

/* A1：u = m1lo[V&0x0f] ^ m1hi[V>>4] */
CL_INLINE uint8x16_t sm4_a1_vec(uint8x16_t v, uint8x16_t m1lo,
                                uint8x16_t m1hi)
{
    uint8x16_t lo = vandq_u8(v, vdupq_n_u8(0x0f));
    uint8x16_t hi = vshrq_n_u8(v, 4);
    return veorq_u8(vqtbl1q_u8(m1lo, lo), vqtbl1q_u8(m1hi, hi));
}

/* unshift：v[src(k)] = u[k]，vqtbl1q_u8(u, unshift) */
CL_INLINE uint8x16_t sm4_unshift_vec(uint8x16_t u)
{
    return vqtbl1q_u8(u, vld1q_u8(sm4_unshift));
}

/* A2：c = m2lo[b&0x0f] ^ m2hi[b>>4] */
CL_INLINE uint8x16_t sm4_a2_vec(uint8x16_t b, uint8x16_t m2lo,
                                uint8x16_t m2hi)
{
    uint8x16_t lo = vandq_u8(b, vdupq_n_u8(0x0f));
    uint8x16_t hi = vshrq_n_u8(b, 4);
    return veorq_u8(vqtbl1q_u8(m2lo, lo), vqtbl1q_u8(m2hi, hi));
}

static uint32_t rotl32(uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}

/* 4 块一组：rk 32 个字，in/out 各 64 字节 */
void cl_sm4_crypt4_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    uint32_t x0[4], x1[4], x2[4], x3[4];
    uint8_t V[16];
    uint8x16_t m1lo, m1hi, m2lo, m2hi;
    int b, j, i;

    m1lo = vld1q_u8(sm4_m1_lo);
    m1hi = vld1q_u8(sm4_m1_hi);
    m2lo = vld1q_u8(sm4_m2_lo);
    m2hi = vld1q_u8(sm4_m2_hi);

    for (b = 0; b < 4; b++) {
        x0[b] = cl_load_be32(in + b * 16);
        x1[b] = cl_load_be32(in + b * 16 + 4);
        x2[b] = cl_load_be32(in + b * 16 + 8);
        x3[b] = cl_load_be32(in + b * 16 + 12);
    }

    for (i = 0; i < 32; i++) {
        uint8x16_t v, u, bb, c;

        /* t[b] = x1^x2^x3^rk[i]，拼成 V（每块 4 字节，MSB 在前） */
        for (b = 0; b < 4; b++) {
            uint32_t t = x1[b] ^ x2[b] ^ x3[b] ^ rk[i];
            for (j = 0; j < 4; j++)
                V[4 * b + j] = (uint8_t)(t >> (8 * (3 - j)));
        }
        v = vld1q_u8(V);
        u = sm4_a1_vec(v, m1lo, m1hi);
        u = sm4_unshift_vec(u);
        bb = vaeseq_u8(u, vdupq_n_u8(0));
        c = sm4_a2_vec(bb, m2lo, m2hi);

        /* s[b] = S(t[b])，字节 MSB 在前 */
        {
            uint8_t cbuf[16];
            vst1q_u8(cbuf, c);
            for (b = 0; b < 4; b++) {
                uint32_t sb = ((uint32_t)cbuf[4 * b] << 24) |
                              ((uint32_t)cbuf[4 * b + 1] << 16) |
                              ((uint32_t)cbuf[4 * b + 2] << 8) |
                              (uint32_t)cbuf[4 * b + 3];
                uint32_t f = sb ^ rotl32(sb, 2) ^ rotl32(sb, 10) ^
                             rotl32(sb, 18) ^ rotl32(sb, 24);
                uint32_t vb = x0[b] ^ f;
                x0[b] = x1[b];
                x1[b] = x2[b];
                x2[b] = x3[b];
                x3[b] = vb;
            }
        }
    }

    for (b = 0; b < 4; b++) {
        cl_store_be32(out + b * 16, x3[b]);
        cl_store_be32(out + b * 16 + 4, x2[b]);
        cl_store_be32(out + b * 16 + 8, x1[b]);
        cl_store_be32(out + b * 16 + 12, x0[b]);
    }
}

/* 8 块：两次 4 块一组 */
void cl_sm4_crypt8_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    cl_sm4_crypt4_neon(rk, in, out);
    cl_sm4_crypt4_neon(rk, in + 64, out + 64);
}

/* 16 块：四组 4 块 */
void cl_sm4_crypt16_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    int g;
    for (g = 0; g < 4; g++)
        cl_sm4_crypt4_neon(rk, in + g * 64, out + g * 64);
}

#else /* !__aarch64__ */

int cl_sm4_neon_available(void)
{
    return 0;
}

#endif
