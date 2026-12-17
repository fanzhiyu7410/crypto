#ifndef CRYPTOLIB_FE256_SOLINAS_H
#define CRYPTOLIB_FE256_SOLINAS_H

/*
 * P-256 / SM2 专用 Solinas 快速约简域乘：
 *   P-256: p = 2^256 - 2^224 + 2^192 + 2^96 - 1
 *   SM2:   p = 2^256 - 2^224 - 2^96 + 2^64 - 1
 * 两者素数在 32 位字上稀疏（2^224/2^192/2^96/2^64 全部字对齐），
 * 由 2^256 ≡ c0 (mod p)（c0 = 2^256 - p）可把 512 位乘积的高 8 个
 * 32 位字按预推导的带符号配方展开折叠回低 256 位；带符号进位传播
 * 后余一个小整数 carry（实测 |carry| ≤ 12），以 ±carry·c0 吸收，
 * 最后归一到 [0, p)。配方经 32 位字对齐展开推导，与精确取模在
 * 随机 512 位输入上对拍验证（tests 的 solinas 向量/差分用例）。
 *
 * 与通用 Montgomery（cl_mont_mul4_inline / cl_mont_mul4_c / ADX）的关系：
 * Fe 值改用规范表示（不乘 R）；Fe 值在 fe256.c 中切换加载/导出边界。
 * 定义 CRYPTOLIB_FE256_NO_SOLINAS 可整体退回纯 Montgomery。
 */
#include <stdint.h>

/* Solinas 开关：默认开启，否定宏可退回 Montgomery。 */
#ifndef CRYPTOLIB_FE256_NO_SOLINAS
#define FE256_SOLINAS 1
#else
#define FE256_SOLINAS 0
#endif

#if !FE256_SOLINAS || (!defined(__GNUC__) && !defined(__clang__))
#define FE256_SOLINAS 0
#endif


/* c0 = 2^256 - p（4×64 位，低位在前） */
static const uint64_t FE_SOL_C0_P256[4] = {
    0x0000000000000001ULL, 0xFFFFFFFF00000000ULL,
    0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFEULL
};
static const uint64_t FE_SOL_C0_SM2[4] = {
    0x0000000000000001ULL, 0x00000000FFFFFFFFULL,
    0x0000000000000000ULL, 0x0000000100000000ULL
};

#if FE256_SOLINAS

/* z[8] = a[4]·b[4]：学校书乘（结构同 cl_mont_mul4_inline 的乘积段）。 */
static inline __attribute__((always_inline)) void
fe_sol_mul512(uint64_t z[8], const uint64_t a[4], const uint64_t b[4])
{
    unsigned __int128 p;
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    uint64_t c;

    p = (unsigned __int128)a[0] * b[0];
    t0 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[0] * b[1] + c;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[0] * b[2] + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[0] * b[3] + c;
    t3 = (uint64_t)p;
    t4 = (uint64_t)(p >> 64);
    t5 = t6 = t7 = 0;

    p = (unsigned __int128)a[1] * b[0] + t1;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[1] * b[1] + t2 + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[1] * b[2] + t3 + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[1] * b[3] + t4 + c;
    t4 = (uint64_t)p;
    t5 = (uint64_t)(p >> 64);

    p = (unsigned __int128)a[2] * b[0] + t2;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[2] * b[1] + t3 + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[2] * b[2] + t4 + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[2] * b[3] + t5 + c;
    t5 = (uint64_t)p;
    t6 = (uint64_t)(p >> 64);

    p = (unsigned __int128)a[3] * b[0] + t3;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[3] * b[1] + t4 + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[3] * b[2] + t5 + c;
    t5 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a[3] * b[3] + t6 + c;
    t6 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);

    z[0] = t0;
    z[1] = t1;
    z[2] = t2;
    z[3] = t3;
    z[4] = t4;
    z[5] = t5;
    z[6] = t6;
    z[7] = t7;
}

/*
 * z[8] = a[4]^2（无符号 512 位乘积）。配对展开：对 i<=j 的项，
 * 对角项 v=P，非对角 v=2P；每字 k 的 lo 部分 <2^64 先累加进 c，
 * 取 z[k] = c & M64 后 c >>= 64，再累加 hi 部分
 * （非对角的 hi = t>>63，可能达到 2^65 位，c 用 128 位承载）。
 */
static inline __attribute__((always_inline)) void
fe_solinas_sqr512(uint64_t z[8], const uint64_t a[4])
{
    unsigned __int128 c = 0;
    unsigned __int128 t, t2;

    /* k=0: a0*a0 */
    t = (unsigned __int128)a[0] * a[0];
    c += (uint64_t)t;
    z[0] = (uint64_t)c;
    c >>= 64;
    c += t >> 64;

    /* k=1: 2*a0*a1 */
    t = (unsigned __int128)a[0] * a[1];
    c += (uint64_t)(t << 1);
    z[1] = (uint64_t)c;
    c >>= 64;
    c += t >> 63;

    /* k=2: 2*a0*a2 + a1*a1 */
    t = (unsigned __int128)a[0] * a[2];
    t2 = (unsigned __int128)a[1] * a[1];
    c += (uint64_t)(t << 1);
    c += (uint64_t)t2;
    z[2] = (uint64_t)c;
    c >>= 64;
    c += t >> 63;
    c += t2 >> 64;

    /* k=3: 2*a0*a3 + 2*a1*a2 */
    t = (unsigned __int128)a[0] * a[3];
    t2 = (unsigned __int128)a[1] * a[2];
    c += (uint64_t)(t << 1);
    c += (uint64_t)(t2 << 1);
    z[3] = (uint64_t)c;
    c >>= 64;
    c += t >> 63;
    c += t2 >> 63;

    /* k=4: 2*a1*a3 + a2*a2 */
    t = (unsigned __int128)a[1] * a[3];
    t2 = (unsigned __int128)a[2] * a[2];
    c += (uint64_t)(t << 1);
    c += (uint64_t)t2;
    z[4] = (uint64_t)c;
    c >>= 64;
    c += t >> 63;
    c += t2 >> 64;

    /* k=5: 2*a2*a3 */
    t = (unsigned __int128)a[2] * a[3];
    c += (uint64_t)(t << 1);
    z[5] = (uint64_t)c;
    c >>= 64;
    c += t >> 63;

    /* k=6: a3*a3 */
    t = (unsigned __int128)a[3] * a[3];
    c += (uint64_t)t;
    z[6] = (uint64_t)c;
    c >>= 64;
    c += t >> 64;

    /* k=7: 仅残余进位 */
    z[7] = (uint64_t)c;
}

/* 共用尾：V + carry·c0，再归一到 [0, mod) */
static inline __attribute__((always_inline)) void
fe_solinas_finish(uint64_t r[4], uint64_t V[4], int64_t carry,
                  const uint64_t mod[4], const uint64_t c0[4])
{
    uint64_t u[5];
    int i;

    u[0] = V[0];
    u[1] = V[1];
    u[2] = V[2];
    u[3] = V[3];
    u[4] = 0;
    if (carry != 0) {
        uint64_t kc = carry > 0 ? (uint64_t)carry : (uint64_t)(-carry);
        uint64_t add[5];
        unsigned __int128 s = 0;
        int neg = carry < 0;

        for (i = 0; i < 4; i++) {
            s += (unsigned __int128)kc * c0[i];
            add[i] = (uint64_t)s;
            s >>= 64;
        }
        add[4] = (uint64_t)s;
        if (!neg) {
            uint64_t cy = 0;

            for (i = 0; i < 5; i++) {
                unsigned __int128 t = (unsigned __int128)u[i] + add[i] + cy;

                u[i] = (uint64_t)t;
                cy = (uint64_t)(t >> 64);
            }
        } else {
            uint64_t borrow = 0;

            for (i = 0; i < 5; i++) {
                unsigned __int128 t =
                    (unsigned __int128)u[i] - add[i] - borrow;

                u[i] = (uint64_t)t;
                borrow = (uint64_t)(t >> 64) ? 1u : 0u;
            }
        }
    }

    /* |carry|≤12 → 至多两次 ±mod */
    for (i = 0; i < 2; i++) {
        if (u[4] >> 63) {
            uint64_t cy = 0;
            int j;

            for (j = 0; j < 4; j++) {
                unsigned __int128 t =
                    (unsigned __int128)u[j] + mod[j] + cy;

                u[j] = (uint64_t)t;
                cy = (uint64_t)(t >> 64);
            }
            u[4] += cy;
        }
    }
    for (i = 0; i < 2; i++) {
        int ge = (u[4] != 0);

        if (!ge) {
            int j;

            for (j = 3; j >= 0; j--) {
                if (u[j] != mod[j]) {
                    ge = u[j] > mod[j];
                    break;
                }
            }
            if (j < 0)
                ge = 1;
        }
        if (!ge)
            break;
        {
            uint64_t borrow = 0;
            int j;

            for (j = 0; j < 4; j++) {
                unsigned __int128 t =
                    (unsigned __int128)u[j] - mod[j] - borrow;

                u[j] = (uint64_t)t;
                borrow = (uint64_t)(t >> 64) ? 1u : 0u;
            }
            u[4] -= borrow;
        }
    }

    r[0] = u[0];
    r[1] = u[1];
    r[2] = u[2];
    r[3] = u[3];
}

/* P-256 专用约简（无 SM2 分支，利指令缓存/预测） */
static inline __attribute__((always_inline)) void
fe_solinas_reduce_p256(uint64_t r[4], const uint64_t z[8],
                       const uint64_t mod[4])
{
    int64_t acc[8];
    int64_t carry = 0;
    uint64_t V[4] = {0, 0, 0, 0};
    int64_t w8, w9, w10, w11, w12, w13, w14, w15;
    int i;

    for (i = 0; i < 8; i++)
        acc[i] = (int64_t)(uint32_t)(z[i >> 1] >> ((i & 1) << 5));

    w8 = (int64_t)(uint32_t)(z[4]);
    w9 = (int64_t)(uint32_t)(z[4] >> 32);
    w10 = (int64_t)(uint32_t)(z[5]);
    w11 = (int64_t)(uint32_t)(z[5] >> 32);
    w12 = (int64_t)(uint32_t)(z[6]);
    w13 = (int64_t)(uint32_t)(z[6] >> 32);
    w14 = (int64_t)(uint32_t)(z[7]);
    w15 = (int64_t)(uint32_t)(z[7] >> 32);

    acc[0] += +w8 + w9 - w11 - w12 - w13 - w14;
    acc[1] += +w9 + w10 - w12 - w13 - w14 - w15;
    acc[2] += +w10 + w11 - w13 - w14 - w15;
    acc[3] += -w8 - w9 + 2 * w11 + 2 * w12 + w13 - w15;
    acc[4] += -w9 - w10 + 2 * w12 + 2 * w13 + w14;
    acc[5] += -w10 - w11 + 2 * w13 + 2 * w14 + w15;
    acc[6] += -w8 - w9 + w13 + 3 * w14 + 2 * w15;
    acc[7] += +w8 - w10 - w11 - w12 - w13 + 3 * w15;

    for (i = 0; i < 8; i++) {
        int64_t t = acc[i] + carry;

        V[i >> 1] |= (uint64_t)(uint32_t)t << ((i & 1) << 5);
        carry = t >> 32;
    }
    fe_solinas_finish(r, V, carry, mod, FE_SOL_C0_P256);
}

static inline __attribute__((always_inline)) void
fe_solinas_reduce_sm2(uint64_t r[4], const uint64_t z[8], const uint64_t mod[4])
{
    int64_t acc[8];
    int64_t carry = 0;
    uint64_t V[4] = {0, 0, 0, 0};
    int64_t w8, w9, w10, w11, w12, w13, w14, w15;
    int i;

    for (i = 0; i < 8; i++)
        acc[i] = (int64_t)(uint32_t)(z[i >> 1] >> ((i & 1) << 5));

    w8 = (int64_t)(uint32_t)(z[4]);
    w9 = (int64_t)(uint32_t)(z[4] >> 32);
    w10 = (int64_t)(uint32_t)(z[5]);
    w11 = (int64_t)(uint32_t)(z[5] >> 32);
    w12 = (int64_t)(uint32_t)(z[6]);
    w13 = (int64_t)(uint32_t)(z[6] >> 32);
    w14 = (int64_t)(uint32_t)(z[7]);
    w15 = (int64_t)(uint32_t)(z[7] >> 32);

    acc[0] += +w8 + w9 + w10 + w11 + w12 + 2 * w13 + 2 * w14 + 2 * w15;
    acc[1] += +w9 + w10 + w11 + w12 + w13 + 2 * w14 + 2 * w15;
    acc[2] += -w8 - w9 - w13 - w14;
    acc[3] += +w8 + w11 + w12 + 2 * w13 + w14 + w15;
    acc[4] += +w9 + w12 + w13 + 2 * w14 + w15;
    acc[5] += +w10 + w13 + w14 + 2 * w15;
    acc[6] += +w11 + w14 + w15;
    acc[7] += +w8 + w9 + w10 + w11 + 2 * w12 + 2 * w13 + 2 * w14 + 3 * w15;

    for (i = 0; i < 8; i++) {
        int64_t t = acc[i] + carry;

        V[i >> 1] |= (uint64_t)(uint32_t)t << ((i & 1) << 5);
        carry = t >> 32;
    }
    fe_solinas_finish(r, V, carry, mod, FE_SOL_C0_SM2);
}

static inline __attribute__((always_inline)) void
fe_solinas_reduce(uint64_t r[4], const uint64_t z[8], const uint64_t mod[4],
                  int is_sm2)
{
    if (is_sm2)
        fe_solinas_reduce_sm2(r, z, mod);
    else
        fe_solinas_reduce_p256(r, z, mod);
}

/* r[4] = a[4]^2 mod p（P-256 / SM2 专用，规范表示）。 */
#if defined(__aarch64__) && !defined(CRYPTOLIB_FE256_NO_SOLINAS_ASM)
/* aarch64 汇编实现（fe256_solinas_arm64.S），叶子函数全寄存器驻留。 */
extern void fe256_sol_mul_mod_p(uint64_t r[4], const uint64_t a[4],
                                const uint64_t b[4], const uint64_t mod[4],
                                int is_sm2);
extern void fe256_sol_sqr_mod_p(uint64_t r[4], const uint64_t a[4],
                                const uint64_t mod[4], int is_sm2);

static inline void
fe_solinas_sqr(uint64_t r[4], const uint64_t a[4], const uint64_t mod[4],
               int is_sm2)
{
    fe256_sol_sqr_mod_p(r, a, mod, is_sm2);
}

/* r[4] = a[4]·b[4] mod p（P-256 / SM2 专用，规范表示）。 */
static inline void
fe_solinas_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
               const uint64_t mod[4], int is_sm2)
{
    fe256_sol_mul_mod_p(r, a, b, mod, is_sm2);
}
#else
static inline __attribute__((always_inline)) void
fe_solinas_sqr(uint64_t r[4], const uint64_t a[4], const uint64_t mod[4],
               int is_sm2)
{
    uint64_t z[8];

    fe_solinas_sqr512(z, a);
    fe_solinas_reduce(r, z, mod, is_sm2);
}

/* r[4] = a[4]·b[4] mod p（P-256 / SM2 专用，规范表示）。 */
static inline __attribute__((always_inline)) void
fe_solinas_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
               const uint64_t mod[4], int is_sm2)
{
    uint64_t z[8];

    fe_sol_mul512(z, a, b);
    fe_solinas_reduce(r, z, mod, is_sm2);
}
#endif

#endif /* FE256_SOLINAS && defined(__GNUC__) && defined(__clang__) */

#endif /* CRYPTOLIB_FE256_SOLINAS_H */
