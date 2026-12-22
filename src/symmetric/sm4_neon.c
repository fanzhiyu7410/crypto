/*
 * SM4 NEON 实现（aarch64，需 HWCAP_AES / +crypto）。
 *
 * S 盒 = A2 o AES_S o A1（见 tools/gen_sm4_affine.py），A1/A2 用半字节
 * vqtbl1q 查表，AES_S 用 AESE（全零轮密钥），全程无秘密相关的内存访问。
 *
 * 状态始终留在向量里（每个 x 字占 4 块/向量，16 块用满 4 组），
 * 不再逐轮搬进搬出通用寄存器——那正是旧版比标量还慢的原因。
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

typedef struct {
    uint8x16_t m1lo, m1hi, m2lo, m2hi;
    uint8x16_t unshift, rot8, rot24, mask, zero;
} Sm4Tab;

CL_INLINE Sm4Tab sm4_tab_load(void)
{
    /* 小端字内循环左移 8 / 24 位对应的字节置换 */
    static const uint8_t r8[16] = {3, 0, 1, 2,  7,  4,  5,  6,
                                   11, 8, 9, 10, 15, 12, 13, 14};
    static const uint8_t r24[16] = {1, 2,  3,  0, 5,  6,  7,  4,
                                    9, 10, 11, 8, 13, 14, 15, 12};
    Sm4Tab t;

    t.m1lo = vld1q_u8(sm4_m1_lo);
    t.m1hi = vld1q_u8(sm4_m1_hi);
    t.m2lo = vld1q_u8(sm4_m2_lo);
    t.m2hi = vld1q_u8(sm4_m2_hi);
    t.unshift = vld1q_u8(sm4_unshift);
    t.rot8 = vld1q_u8(r8);
    t.rot24 = vld1q_u8(r24);
    t.mask = vdupq_n_u8(0x0f);
    t.zero = vdupq_n_u8(0);
    return t;
}

/* L(S(x)) */
CL_INLINE uint32x4_t sm4_t_vec(uint32x4_t xw, const Sm4Tab *t)
{
    uint8x16_t x = vreinterpretq_u8_u32(xw);
    uint8x16_t s, r;
    uint32x4_t u;

    x = veorq_u8(vqtbl1q_u8(t->m1lo, vandq_u8(x, t->mask)),
                 vqtbl1q_u8(t->m1hi, vshrq_n_u8(x, 4)));
    x = vaeseq_u8(vqtbl1q_u8(x, t->unshift), t->zero);
    s = veorq_u8(vqtbl1q_u8(t->m2lo, vandq_u8(x, t->mask)),
                 vqtbl1q_u8(t->m2hi, vshrq_n_u8(x, 4)));

    /* L(b) = b ^ (b<<<24) ^ ((b ^ (b<<<8) ^ (b<<<16)) <<< 2) */
    r = veorq_u8(veorq_u8(s, vqtbl1q_u8(s, t->rot8)),
                 vreinterpretq_u8_u16(vrev32q_u16(vreinterpretq_u16_u8(s))));
    u = vreinterpretq_u32_u8(r);
    u = vsriq_n_u32(vshlq_n_u32(u, 2), u, 30);
    return veorq_u32(
        u, vreinterpretq_u32_u8(veorq_u8(s, vqtbl1q_u8(s, t->rot24))));
}

/* 一轮：a ^= T(b ^ c ^ d ^ rk)，对 g 组（每组 4 块）同时做 */
#define SM4_RND(g, a, b, c, d, k)                                              \
    do {                                                                       \
        const uint32x4_t k_ = vld1q_dup_u32(rk + (k));                         \
        int j_;                                                                \
        for (j_ = 0; j_ < (g); j_++)                                           \
            a[j_] = veorq_u32(                                                 \
                a[j_], sm4_t_vec(veorq_u32(veorq_u32(b[j_], c[j_]),            \
                                           veorq_u32(d[j_], k_)),              \
                                 &t));                                         \
    } while (0)

#define SM4_NEON_BODY(g)                                                       \
    do {                                                                       \
        const Sm4Tab t = sm4_tab_load();                                       \
        uint32x4_t x0[g], x1[g], x2[g], x3[g];                                 \
        int i, j;                                                              \
        for (j = 0; j < (g); j++) {                                            \
            uint32x4x4_t w =                                                   \
                vld4q_u32((const uint32_t *)(const void *)(in + j * 64));      \
            x0[j] = vreinterpretq_u32_u8(                                      \
                vrev32q_u8(vreinterpretq_u8_u32(w.val[0])));                  \
            x1[j] = vreinterpretq_u32_u8(                                      \
                vrev32q_u8(vreinterpretq_u8_u32(w.val[1])));                  \
            x2[j] = vreinterpretq_u32_u8(                                      \
                vrev32q_u8(vreinterpretq_u8_u32(w.val[2])));                  \
            x3[j] = vreinterpretq_u32_u8(                                      \
                vrev32q_u8(vreinterpretq_u8_u32(w.val[3])));                  \
        }                                                                      \
        for (i = 0; i < 32; i += 4) {                                          \
            SM4_RND(g, x0, x1, x2, x3, i);                                     \
            SM4_RND(g, x1, x2, x3, x0, i + 1);                                 \
            SM4_RND(g, x2, x3, x0, x1, i + 2);                                 \
            SM4_RND(g, x3, x0, x1, x2, i + 3);                                 \
        }                                                                      \
        for (j = 0; j < (g); j++) {                                            \
            uint32x4x4_t w;                                                    \
            w.val[0] = vreinterpretq_u32_u8(                                   \
                vrev32q_u8(vreinterpretq_u8_u32(x3[j])));                      \
            w.val[1] = vreinterpretq_u32_u8(                                   \
                vrev32q_u8(vreinterpretq_u8_u32(x2[j])));                      \
            w.val[2] = vreinterpretq_u32_u8(                                   \
                vrev32q_u8(vreinterpretq_u8_u32(x1[j])));                      \
            w.val[3] = vreinterpretq_u32_u8(                                   \
                vrev32q_u8(vreinterpretq_u8_u32(x0[j])));                      \
            vst4q_u32((uint32_t *)(void *)(out + j * 64), w);                  \
        }                                                                      \
    } while (0)

void cl_sm4_crypt4_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    SM4_NEON_BODY(1);
}

void cl_sm4_crypt8_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    SM4_NEON_BODY(2);
}

void cl_sm4_crypt16_neon(const uint32_t rk[32], const uint8_t *in, uint8_t *out)
{
    SM4_NEON_BODY(4);
}

#else /* !__aarch64__ */

int cl_sm4_neon_available(void)
{
    return 0;
}

#endif
