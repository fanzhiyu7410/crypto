#ifndef CRYPTOLIB_MONT_INLINE_H
#define CRYPTOLIB_MONT_INLINE_H

/*
 * 热路径内联 Montgomery：跨翻译单元消掉调用开销（fe256 / fe384）。
 * 仅 GCC/Clang；与 mont_adx.c 的 MONT4_STEP 同构。
 */
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)

static inline void cl_mont_cond_sub4(uint64_t r[4], const uint64_t t[5],
                                     const uint64_t m[4])
{
    uint64_t diff[4];
    uint64_t borrow = 0;
    int ge;
    int i;

    ge = (t[4] != 0);
    if (!ge) {
        for (i = 3; i >= 0; i--) {
            if (t[i] != m[i]) {
                ge = t[i] > m[i];
                break;
            }
        }
        if (i < 0)
            ge = 1;
    }
    if (!ge) {
        for (i = 0; i < 4; i++)
            r[i] = t[i];
        return;
    }
    for (i = 0; i < 4; i++) {
        unsigned __int128 v =
            (unsigned __int128)t[i] - m[i] - borrow;
        diff[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }
    for (i = 0; i < 4; i++)
        r[i] = diff[i];
}

#define CL_MONT4_STEP(bi)                                                      \
    do {                                                                       \
        unsigned __int128 c_, s_;                                              \
        uint64_t u_;                                                           \
        s_ = (unsigned __int128)t0 + (unsigned __int128)(a)[0] * (bi);         \
        t0 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t1 + (unsigned __int128)(a)[1] * (bi) + c_;    \
        t1 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t2 + (unsigned __int128)(a)[2] * (bi) + c_;    \
        t2 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t3 + (unsigned __int128)(a)[3] * (bi) + c_;    \
        t3 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t4 + c_;                                       \
        t4 = (uint64_t)s_;                                                     \
        t5 = (uint64_t)(s_ >> 64);                                             \
        u_ = t0 * (n0);                                                        \
        s_ = (unsigned __int128)t0 + (unsigned __int128)u_ * (m)[0];           \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t1 + (unsigned __int128)u_ * (m)[1] + c_;      \
        t0 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t2 + (unsigned __int128)u_ * (m)[2] + c_;      \
        t1 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t3 + (unsigned __int128)u_ * (m)[3] + c_;      \
        t2 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t4 + c_;                                       \
        t3 = (uint64_t)s_;                                                     \
        t4 = (uint64_t)((unsigned __int128)t5 + (s_ >> 64));                   \
        t5 = 0;                                                                \
    } while (0)

#if defined(__aarch64__)
/*
 * aarch64：schoolbook 乘 + 4 步 REDC（乘与约化分离，利于 ILP）。
 * 与 CIOS 同余；比独立 mont_arm64.S 快（无调用约定），通常 ≥ 原 CIOS。
 */
static inline __attribute__((always_inline)) void
cl_mont_mul4_inline(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                    const uint64_t m[4], uint64_t n0)
{
    unsigned __int128 p;
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    uint64_t c, u;
    uint64_t w[5];

    /* t = a * b（8 肢） */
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

    /* 4 次 REDC：每次清掉最低肢并右移一肢 */
    u = t0 * n0;
    p = (unsigned __int128)t0 + (unsigned __int128)u * m[0];
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t1 + (unsigned __int128)u * m[1] + c;
    t0 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t2 + (unsigned __int128)u * m[2] + c;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t3 + (unsigned __int128)u * m[3] + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t4 + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t5 + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t6 + c;
    t5 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t7 + c;
    t6 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);

    u = t0 * n0;
    p = (unsigned __int128)t0 + (unsigned __int128)u * m[0];
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t1 + (unsigned __int128)u * m[1] + c;
    t0 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t2 + (unsigned __int128)u * m[2] + c;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t3 + (unsigned __int128)u * m[3] + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t4 + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t5 + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t6 + c;
    t5 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t7 + c;
    t6 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);

    u = t0 * n0;
    p = (unsigned __int128)t0 + (unsigned __int128)u * m[0];
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t1 + (unsigned __int128)u * m[1] + c;
    t0 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t2 + (unsigned __int128)u * m[2] + c;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t3 + (unsigned __int128)u * m[3] + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t4 + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t5 + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t6 + c;
    t5 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t7 + c;
    t6 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);

    u = t0 * n0;
    p = (unsigned __int128)t0 + (unsigned __int128)u * m[0];
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t1 + (unsigned __int128)u * m[1] + c;
    t0 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t2 + (unsigned __int128)u * m[2] + c;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t3 + (unsigned __int128)u * m[3] + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t4 + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t5 + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t6 + c;
    t5 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t7 + c;
    t6 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);

    /* 四次移位后结果在 t0..t3，进位在 t4 */
    w[0] = t0;
    w[1] = t1;
    w[2] = t2;
    w[3] = t3;
    w[4] = t4;
    cl_mont_cond_sub4(r, w, m);
}
#else /* !aarch64：CIOS */
static inline __attribute__((always_inline)) void
cl_mont_mul4_inline(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                    const uint64_t m[4], uint64_t n0)
{
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5 = 0;
    uint64_t t[5];

    CL_MONT4_STEP(b[0]);
    CL_MONT4_STEP(b[1]);
    CL_MONT4_STEP(b[2]);
    CL_MONT4_STEP(b[3]);
    t[0] = t0;
    t[1] = t1;
    t[2] = t2;
    t[3] = t3;
    t[4] = t4;
    cl_mont_cond_sub4(r, t, m);
}
#endif /* __aarch64__ */

#undef CL_MONT4_STEP

/* 6 肢（P-384）：寄存器驻留 CIOS */
#define CL_MONT6_STEP(bi)                                                      \
    do {                                                                       \
        unsigned __int128 c_, s_;                                              \
        uint64_t u_;                                                           \
        s_ = (unsigned __int128)t0 + (unsigned __int128)(a)[0] * (bi);         \
        t0 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t1 + (unsigned __int128)(a)[1] * (bi) + c_;    \
        t1 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t2 + (unsigned __int128)(a)[2] * (bi) + c_;    \
        t2 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t3 + (unsigned __int128)(a)[3] * (bi) + c_;    \
        t3 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t4 + (unsigned __int128)(a)[4] * (bi) + c_;    \
        t4 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t5 + (unsigned __int128)(a)[5] * (bi) + c_;    \
        t5 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t6 + c_;                                       \
        t6 = (uint64_t)s_;                                                     \
        t7 = (uint64_t)(s_ >> 64);                                             \
        u_ = t0 * (n0);                                                        \
        s_ = (unsigned __int128)t0 + (unsigned __int128)u_ * (m)[0];           \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t1 + (unsigned __int128)u_ * (m)[1] + c_;      \
        t0 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t2 + (unsigned __int128)u_ * (m)[2] + c_;      \
        t1 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t3 + (unsigned __int128)u_ * (m)[3] + c_;      \
        t2 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t4 + (unsigned __int128)u_ * (m)[4] + c_;      \
        t3 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t5 + (unsigned __int128)u_ * (m)[5] + c_;      \
        t4 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t6 + c_;                                       \
        t5 = (uint64_t)s_;                                                     \
        t6 = (uint64_t)((unsigned __int128)t7 + (s_ >> 64));                   \
        t7 = 0;                                                                \
    } while (0)

static inline void cl_mont_cond_sub6(uint64_t r[6], const uint64_t t[7],
                                     const uint64_t m[6])
{
    uint64_t diff[6];
    uint64_t borrow = 0;
    int ge;
    int i;

    ge = (t[6] != 0);
    if (!ge) {
        for (i = 5; i >= 0; i--) {
            if (t[i] != m[i]) {
                ge = t[i] > m[i];
                break;
            }
        }
        if (i < 0)
            ge = 1;
    }
    if (!ge) {
        for (i = 0; i < 6; i++)
            r[i] = t[i];
        return;
    }
    for (i = 0; i < 6; i++) {
        unsigned __int128 v =
            (unsigned __int128)t[i] - m[i] - borrow;
        diff[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }
    for (i = 0; i < 6; i++)
        r[i] = diff[i];
}

static inline __attribute__((always_inline)) void
cl_mont_mul6_inline(uint64_t r[6], const uint64_t a[6], const uint64_t b[6],
                    const uint64_t m[6], uint64_t n0)
{
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5 = 0, t6 = 0, t7 = 0;
    uint64_t t[7];

    CL_MONT6_STEP(b[0]);
    CL_MONT6_STEP(b[1]);
    CL_MONT6_STEP(b[2]);
    CL_MONT6_STEP(b[3]);
    CL_MONT6_STEP(b[4]);
    CL_MONT6_STEP(b[5]);
    t[0] = t0;
    t[1] = t1;
    t[2] = t2;
    t[3] = t3;
    t[4] = t4;
    t[5] = t5;
    t[6] = t6;
    cl_mont_cond_sub6(r, t, m);
}

#undef CL_MONT6_STEP

#endif /* GCC/Clang */

#endif /* CRYPTOLIB_MONT_INLINE_H */
