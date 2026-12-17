/*
 * SM4 S 盒的 NEON 实现（aarch64，需 HWCAP_AES / +crypto）。
 *
 * 利用 SM4 S 盒 = A2 o AES_S o A1 的仿射等价（见 tools/gen_sm4_affine.py），
 * 用 vaeseq_u8（含 ShiftRows）+ vqtbl1q_u8 nibble 表实现 S 盒：
 *   u = A1(V)
 *   v = unshift(u)   （抵消 vaeseq 的 ShiftRows）
 *   b = vaeseq_u8(v, 0) = SubBytes(ShiftRows(v)) = SubBytes(u)
 *   c = A2(b)
 * 4/8 块并行（4 个 t 值拼成 16 字节向量），S 盒一步算完。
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

static uint32_t sm4_l32(uint32_t sb)
{
    return sb ^ rotl32(sb, 2) ^ rotl32(sb, 10) ^ rotl32(sb, 18) ^
           rotl32(sb, 24);
}

/* 把 4 个 t 字打包成 NEON 向量（每字 4 字节，MSB 在前） */
static uint8x16_t sm4_pack4(const uint32_t t[4])
{
    uint8_t V[16];
    int b, j;

    for (b = 0; b < 4; b++)
        for (j = 0; j < 4; j++)
            V[4 * b + j] = (uint8_t)(t[b] >> (8 * (3 - j)));
    return vld1q_u8(V);
}

static void sm4_unpack4(uint32_t sb[4], uint8x16_t c)
{
    uint8_t cbuf[16];
    int b;

    vst1q_u8(cbuf, c);
    for (b = 0; b < 4; b++)
        sb[b] = ((uint32_t)cbuf[4 * b] << 24) |
                ((uint32_t)cbuf[4 * b + 1] << 16) |
                ((uint32_t)cbuf[4 * b + 2] << 8) |
                (uint32_t)cbuf[4 * b + 3];
}

/* 4 块一组：rk 32 个字，in/out 各 64 字节 */
void cl_sm4_crypt4_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    uint32_t x0[4], x1[4], x2[4], x3[4];
    uint8x16_t m1lo, m1hi, m2lo, m2hi;
    int b, i;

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
        uint32_t t[4], sb[4];
        uint8x16_t v, u, bb, c;

        for (b = 0; b < 4; b++)
            t[b] = x1[b] ^ x2[b] ^ x3[b] ^ rk[i];
        v = sm4_pack4(t);
        u = sm4_a1_vec(v, m1lo, m1hi);
        u = sm4_unshift_vec(u);
        bb = vaeseq_u8(u, vdupq_n_u8(0));
        c = sm4_a2_vec(bb, m2lo, m2hi);
        sm4_unpack4(sb, c);
        for (b = 0; b < 4; b++) {
            uint32_t vb = x0[b] ^ sm4_l32(sb[b]);
            x0[b] = x1[b];
            x1[b] = x2[b];
            x2[b] = x3[b];
            x3[b] = vb;
        }
    }

    for (b = 0; b < 4; b++) {
        cl_store_be32(out + b * 16, x3[b]);
        cl_store_be32(out + b * 16 + 4, x2[b]);
        cl_store_be32(out + b * 16 + 8, x1[b]);
        cl_store_be32(out + b * 16 + 12, x0[b]);
    }
}

/*
 * 8 块真并行：两路 S 盒向量同轮发出，摊薄表加载与轮常量开销。
 */
void cl_sm4_crypt8_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    uint32_t x0[8], x1[8], x2[8], x3[8];
    uint8x16_t m1lo, m1hi, m2lo, m2hi;
    int b, i;

    m1lo = vld1q_u8(sm4_m1_lo);
    m1hi = vld1q_u8(sm4_m1_hi);
    m2lo = vld1q_u8(sm4_m2_lo);
    m2hi = vld1q_u8(sm4_m2_hi);

    for (b = 0; b < 8; b++) {
        x0[b] = cl_load_be32(in + b * 16);
        x1[b] = cl_load_be32(in + b * 16 + 4);
        x2[b] = cl_load_be32(in + b * 16 + 8);
        x3[b] = cl_load_be32(in + b * 16 + 12);
    }

    for (i = 0; i < 32; i++) {
        uint32_t t0[4], t1[4], sb0[4], sb1[4];
        uint8x16_t v0, v1, u0, u1, b0, b1, c0, c1;

        for (b = 0; b < 4; b++) {
            t0[b] = x1[b] ^ x2[b] ^ x3[b] ^ rk[i];
            t1[b] = x1[b + 4] ^ x2[b + 4] ^ x3[b + 4] ^ rk[i];
        }
        v0 = sm4_pack4(t0);
        v1 = sm4_pack4(t1);
        u0 = sm4_unshift_vec(sm4_a1_vec(v0, m1lo, m1hi));
        u1 = sm4_unshift_vec(sm4_a1_vec(v1, m1lo, m1hi));
        b0 = vaeseq_u8(u0, vdupq_n_u8(0));
        b1 = vaeseq_u8(u1, vdupq_n_u8(0));
        c0 = sm4_a2_vec(b0, m2lo, m2hi);
        c1 = sm4_a2_vec(b1, m2lo, m2hi);
        sm4_unpack4(sb0, c0);
        sm4_unpack4(sb1, c1);
        for (b = 0; b < 4; b++) {
            uint32_t vb0 = x0[b] ^ sm4_l32(sb0[b]);
            uint32_t vb1 = x0[b + 4] ^ sm4_l32(sb1[b]);
            x0[b] = x1[b];
            x1[b] = x2[b];
            x2[b] = x3[b];
            x3[b] = vb0;
            x0[b + 4] = x1[b + 4];
            x1[b + 4] = x2[b + 4];
            x2[b + 4] = x3[b + 4];
            x3[b + 4] = vb1;
        }
    }

    for (b = 0; b < 8; b++) {
        cl_store_be32(out + b * 16, x3[b]);
        cl_store_be32(out + b * 16 + 4, x2[b]);
        cl_store_be32(out + b * 16 + 8, x1[b]);
        cl_store_be32(out + b * 16 + 12, x0[b]);
    }
}

/* 16 块：两组 8 块 */
void cl_sm4_crypt16_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    cl_sm4_crypt8_neon(rk, in, out);
    cl_sm4_crypt8_neon(rk, in + 128, out + 128);
}

#else /* !__aarch64__ */

int cl_sm4_neon_available(void)
{
    return 0;
}

#endif
