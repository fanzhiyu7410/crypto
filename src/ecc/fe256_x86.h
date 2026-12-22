#ifndef CRYPTOLIB_FE256_X86_H
#define CRYPTOLIB_FE256_X86_H

/*
 * P-256 / SM2 专用 Montgomery 域运算（x86-64，MULX + ADCX/ADOX）。
 *
 * 两个素数的最低肢都是 2^64-1，所以 n0 = 1，每步约化的商就是最低肢 u，
 * (t + u·p) / 2^64 只需要移位和加减，不需要乘法：
 *   P-256: limb1 += u<<32, limb2 += u>>32,
 *          limb3:4 += u·(2^64 - 2^32 + 1)
 *   SM2:   limb1 += u - (u<<32), limb2 -= u>>32,
 *          limb3 -= u<<32,       limb4 += u - (u>>32)
 *
 * 输入 < p，输出 < p；全程无数据相关分支。调用方须确认 BMI2+ADX 可用。
 * add/sub 只用基础指令，可无条件调用。
 */
#include <stdint.h>

#if (defined(__x86_64__) || defined(_M_X64)) &&                                \
    (defined(__GNUC__) || defined(__clang__))
#define FE256_X86 1

#define FE_X86_INLINE static inline __attribute__((always_inline))

static const uint64_t cl_fe_p256_p[4] = {
    0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL,
    0x0000000000000000ULL, 0xFFFFFFFF00000001ULL};
static const uint64_t cl_fe_sm2_p[4] = {
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFEFFFFFFFFULL};

/* u 是被消去的最低肢；a1..a5 是其上各肢。破坏 u、L、H、rdx。 */
#define FE_RED_P256(u, a1, a2, a3, a4, a5)                                     \
    "movq %[" u "], %[L]\n\t"                                                  \
    "movq %[" u "], %[H]\n\t"                                                  \
    "movq %[" u "], %%rdx\n\t"                                                 \
    "shlq $32, %[L]\n\t"                                                       \
    "shrq $32, %[H]\n\t"                                                       \
    "subq %[L], %%rdx\n\t"                                                     \
    "sbbq %[H], %[" u "]\n\t"                                                  \
    "addq %[L], %[" a1 "]\n\t"                                                 \
    "adcq %[H], %[" a2 "]\n\t"                                                 \
    "adcq %%rdx, %[" a3 "]\n\t"                                                \
    "adcq %[" u "], %[" a4 "]\n\t"                                             \
    "adcq $0, %[" a5 "]\n\t"

#define FE_RED_SM2(u, a1, a2, a3, a4, a5)                                      \
    "movq %[" u "], %[L]\n\t"                                                  \
    "movq %[" u "], %[H]\n\t"                                                  \
    "shlq $32, %[L]\n\t"                                                       \
    "shrq $32, %[H]\n\t"                                                       \
    "addq %[" u "], %[" a1 "]\n\t"                                             \
    "adcq $0, %[" a2 "]\n\t"                                                   \
    "adcq $0, %[" a3 "]\n\t"                                                   \
    "adcq %[" u "], %[" a4 "]\n\t"                                             \
    "adcq $0, %[" a5 "]\n\t"                                                   \
    "subq %[L], %[" a1 "]\n\t"                                                 \
    "sbbq %[H], %[" a2 "]\n\t"                                                 \
    "sbbq %[L], %[" a3 "]\n\t"                                                 \
    "sbbq %[H], %[" a4 "]\n\t"                                                 \
    "sbbq $0, %[" a5 "]\n\t"

/* 平方用：只在 4 肢窗口内约化，新的最高肢写回 u（结果 < 2^256）。 */
#define FE_RED4_P256(u, a1, a2, a3)                                            \
    "movq %[" u "], %[L]\n\t"                                                  \
    "movq %[" u "], %[H]\n\t"                                                  \
    "movq %[" u "], %%rdx\n\t"                                                 \
    "shlq $32, %[L]\n\t"                                                       \
    "shrq $32, %[H]\n\t"                                                       \
    "subq %[L], %%rdx\n\t"                                                     \
    "sbbq %[H], %[" u "]\n\t"                                                  \
    "addq %[L], %[" a1 "]\n\t"                                                 \
    "adcq %[H], %[" a2 "]\n\t"                                                 \
    "adcq %%rdx, %[" a3 "]\n\t"                                                \
    "adcq $0, %[" u "]\n\t"

#define FE_RED4_SM2(u, a1, a2, a3)                                             \
    "movq %[" u "], %[L]\n\t"                                                  \
    "movq %[" u "], %[H]\n\t"                                                  \
    "shlq $32, %[L]\n\t"                                                       \
    "shrq $32, %[H]\n\t"                                                       \
    "addq %[" u "], %[" a1 "]\n\t"                                             \
    "adcq $0, %[" a2 "]\n\t"                                                   \
    "adcq $0, %[" a3 "]\n\t"                                                   \
    "adcq $0, %[" u "]\n\t"                                                    \
    "subq %[L], %[" a1 "]\n\t"                                                 \
    "sbbq %[H], %[" a2 "]\n\t"                                                 \
    "sbbq %[L], %[" a3 "]\n\t"                                                 \
    "sbbq %[H], %[" u "]\n\t"

/* 累加 a[]·b[off/8]；a0..a4 为现有肢，top 置零后接收进位。 */
#define FE_ROW(off, a0, a1, a2, a3, a4, top)                                   \
    "movq " off "(%[b]), %%rdx\n\t"                                            \
    "xorl %k[" top "], %k[" top "]\n\t"                                        \
    "mulxq 0(%[a]), %[L], %[H]\n\t"                                            \
    "adcxq %[L], %[" a0 "]\n\t"                                                \
    "adoxq %[H], %[" a1 "]\n\t"                                                \
    "mulxq 8(%[a]), %[L], %[H]\n\t"                                            \
    "adcxq %[L], %[" a1 "]\n\t"                                                \
    "adoxq %[H], %[" a2 "]\n\t"                                                \
    "mulxq 16(%[a]), %[L], %[H]\n\t"                                           \
    "adcxq %[L], %[" a2 "]\n\t"                                                \
    "adoxq %[H], %[" a3 "]\n\t"                                                \
    "mulxq 24(%[a]), %[L], %[H]\n\t"                                           \
    "adcxq %[L], %[" a3 "]\n\t"                                                \
    "adoxq %[H], %[" a4 "]\n\t"                                                \
    "adcxq %[" top "], %[" a4 "]\n\t"                                          \
    "adoxq %[" top "], %[" top "]\n\t"                                         \
    "adcq $0, %[" top "]\n\t"

/* (c:r3:r2:r1:r0) 条件减 p；x 为额外临时。 */
#define FE_CSUB(r0, r1, r2, r3, c, x)                                          \
    "movq %[" r0 "], %[L]\n\t"                                                 \
    "movq %[" r1 "], %[H]\n\t"                                                 \
    "movq %[" r2 "], %%rdx\n\t"                                                \
    "movq %[" r3 "], %[" x "]\n\t"                                             \
    "subq $-1, %[L]\n\t"                                                       \
    "sbbq %[p1], %[H]\n\t"                                                     \
    "sbbq %[p2], %%rdx\n\t"                                                    \
    "sbbq %[p3], %[" x "]\n\t"                                                 \
    "sbbq $0, %[" c "]\n\t"                                                    \
    "cmovncq %[L], %[" r0 "]\n\t"                                              \
    "cmovncq %[H], %[" r1 "]\n\t"                                              \
    "cmovncq %%rdx, %[" r2 "]\n\t"                                             \
    "cmovncq %[" x "], %[" r3 "]\n\t"

#define FE_DEFINE_MUL(name, P, RED)                                            \
    FE_X86_INLINE void name(uint64_t r[4], const uint64_t a[4],                \
                            const uint64_t b[4])                               \
    {                                                                          \
        uint64_t t0, t1, t2, t3, t4, t5, L, H;                                 \
        __asm__(                                                               \
            "movq 0(%[b]), %%rdx\n\t"                                          \
            "mulxq 0(%[a]), %[t0], %[t1]\n\t"                                  \
            "mulxq 8(%[a]), %[L], %[t2]\n\t"                                   \
            "addq %[L], %[t1]\n\t"                                             \
            "mulxq 16(%[a]), %[L], %[t3]\n\t"                                  \
            "adcq %[L], %[t2]\n\t"                                             \
            "mulxq 24(%[a]), %[L], %[t4]\n\t"                                  \
            "adcq %[L], %[t3]\n\t"                                             \
            "adcq $0, %[t4]\n\t"                                               \
            "xorl %k[t5], %k[t5]\n\t"                                          \
            RED("t0", "t1", "t2", "t3", "t4", "t5")                            \
            FE_ROW("8", "t1", "t2", "t3", "t4", "t5", "t0")                    \
            RED("t1", "t2", "t3", "t4", "t5", "t0")                            \
            FE_ROW("16", "t2", "t3", "t4", "t5", "t0", "t1")                   \
            RED("t2", "t3", "t4", "t5", "t0", "t1")                            \
            FE_ROW("24", "t3", "t4", "t5", "t0", "t1", "t2")                   \
            RED("t3", "t4", "t5", "t0", "t1", "t2")                            \
            FE_CSUB("t4", "t5", "t0", "t1", "t2", "t3")                        \
            : [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2),                  \
              [t3] "=&r"(t3), [t4] "=&r"(t4), [t5] "=&r"(t5),                  \
              [L] "=&r"(L), [H] "=&r"(H)                                       \
            : [a] "r"(a), [b] "r"(b), [p1] "m"(P[1]), [p2] "m"(P[2]), [p3] "m"(P[3]), \
              "m"(*(const uint64_t(*)[4])a), "m"(*(const uint64_t(*)[4])b)     \
            : "rdx", "cc");                                                    \
        r[0] = t4;                                                             \
        r[1] = t5;                                                             \
        r[2] = t0;                                                             \
        r[3] = t1;                                                             \
    }

#define FE_DEFINE_SQR(name, P, RED4)                                           \
    FE_X86_INLINE void name(uint64_t r[4], const uint64_t a[4])                \
    {                                                                          \
        uint64_t z0, z1, z2, z3, z4, z5, z6, z7, L, H;                         \
        __asm__(                                                               \
            "movq 0(%[a]), %%rdx\n\t"                                          \
            "mulxq 8(%[a]), %[z1], %[z2]\n\t"                                  \
            "mulxq 16(%[a]), %[L], %[z3]\n\t"                                  \
            "addq %[L], %[z2]\n\t"                                             \
            "mulxq 24(%[a]), %[L], %[z4]\n\t"                                  \
            "adcq %[L], %[z3]\n\t"                                             \
            "adcq $0, %[z4]\n\t"                                               \
            "movq 8(%[a]), %%rdx\n\t"                                          \
            "xorl %k[z5], %k[z5]\n\t"                                          \
            "mulxq 16(%[a]), %[L], %[H]\n\t"                                   \
            "adcxq %[L], %[z3]\n\t"                                            \
            "adoxq %[H], %[z4]\n\t"                                            \
            "mulxq 24(%[a]), %[L], %[H]\n\t"                                   \
            "adcxq %[L], %[z4]\n\t"                                            \
            "adoxq %[H], %[z5]\n\t"                                            \
            "adcq $0, %[z5]\n\t"                                               \
            "movq 16(%[a]), %%rdx\n\t"                                         \
            "mulxq 24(%[a]), %[L], %[z6]\n\t"                                  \
            "addq %[L], %[z5]\n\t"                                             \
            "adcq $0, %[z6]\n\t"                                               \
            "xorl %k[z7], %k[z7]\n\t"                                          \
            "addq %[z1], %[z1]\n\t"                                            \
            "adcq %[z2], %[z2]\n\t"                                            \
            "adcq %[z3], %[z3]\n\t"                                            \
            "adcq %[z4], %[z4]\n\t"                                            \
            "adcq %[z5], %[z5]\n\t"                                            \
            "adcq %[z6], %[z6]\n\t"                                            \
            "adcq %[z7], %[z7]\n\t"                                            \
            "movq 0(%[a]), %%rdx\n\t"                                          \
            "mulxq %%rdx, %[z0], %[L]\n\t"                                     \
            "addq %[L], %[z1]\n\t"                                             \
            "movq 8(%[a]), %%rdx\n\t"                                          \
            "mulxq %%rdx, %[L], %[H]\n\t"                                      \
            "adcq %[L], %[z2]\n\t"                                             \
            "adcq %[H], %[z3]\n\t"                                             \
            "movq 16(%[a]), %%rdx\n\t"                                         \
            "mulxq %%rdx, %[L], %[H]\n\t"                                      \
            "adcq %[L], %[z4]\n\t"                                             \
            "adcq %[H], %[z5]\n\t"                                             \
            "movq 24(%[a]), %%rdx\n\t"                                         \
            "mulxq %%rdx, %[L], %[H]\n\t"                                      \
            "adcq %[L], %[z6]\n\t"                                             \
            "adcq %[H], %[z7]\n\t"                                             \
            RED4("z0", "z1", "z2", "z3")                                       \
            RED4("z1", "z2", "z3", "z0")                                       \
            RED4("z2", "z3", "z0", "z1")                                       \
            RED4("z3", "z0", "z1", "z2")                                       \
            "addq %[z4], %[z0]\n\t"                                            \
            "adcq %[z5], %[z1]\n\t"                                            \
            "adcq %[z6], %[z2]\n\t"                                            \
            "adcq %[z7], %[z3]\n\t"                                            \
            "movl $0, %k[z4]\n\t"                                              \
            "adcq $0, %[z4]\n\t"                                               \
            FE_CSUB("z0", "z1", "z2", "z3", "z4", "z5")                        \
            : [z0] "=&r"(z0), [z1] "=&r"(z1), [z2] "=&r"(z2),                  \
              [z3] "=&r"(z3), [z4] "=&r"(z4), [z5] "=&r"(z5),                  \
              [z6] "=&r"(z6), [z7] "=&r"(z7), [L] "=&r"(L), [H] "=&r"(H)       \
            : [a] "r"(a), [p1] "m"(P[1]), [p2] "m"(P[2]), [p3] "m"(P[3]), "m"(*(const uint64_t(*)[4])a) \
            : "rdx", "cc");                                                    \
        r[0] = z0;                                                             \
        r[1] = z1;                                                             \
        r[2] = z2;                                                             \
        r[3] = z3;                                                             \
    }

#define FE_DEFINE_ADDSUB(addname, subname, P)                                  \
    FE_X86_INLINE void addname(uint64_t r[4], const uint64_t a[4],             \
                               const uint64_t b[4])                            \
    {                                                                          \
        uint64_t t0 = a[0], t1 = a[1], t2 = a[2], t3 = a[3];                   \
        uint64_t d0, d1, d2, d3, c;                                            \
        __asm__("xorl %k[c], %k[c]\n\t"                                        \
                "addq %[b0], %[t0]\n\t"                                        \
                "adcq %[b1], %[t1]\n\t"                                        \
                "adcq %[b2], %[t2]\n\t"                                        \
                "adcq %[b3], %[t3]\n\t"                                        \
                "adcq $0, %[c]\n\t"                                            \
                "movq %[t0], %[d0]\n\t"                                        \
                "movq %[t1], %[d1]\n\t"                                        \
                "movq %[t2], %[d2]\n\t"                                        \
                "movq %[t3], %[d3]\n\t"                                        \
                "subq $-1, %[t0]\n\t"                                          \
                "sbbq %[p1], %[t1]\n\t"                                        \
                "sbbq %[p2], %[t2]\n\t"                                        \
                "sbbq %[p3], %[t3]\n\t"                                        \
                "sbbq $0, %[c]\n\t"                                            \
                "cmovcq %[d0], %[t0]\n\t"                                      \
                "cmovcq %[d1], %[t1]\n\t"                                      \
                "cmovcq %[d2], %[t2]\n\t"                                      \
                "cmovcq %[d3], %[t3]\n\t"                                      \
                : [t0] "+&r"(t0), [t1] "+&r"(t1), [t2] "+&r"(t2),              \
                  [t3] "+&r"(t3), [d0] "=&r"(d0), [d1] "=&r"(d1),              \
                  [d2] "=&r"(d2), [d3] "=&r"(d3), [c] "=&r"(c)                 \
                : [b0] "m"(b[0]), [b1] "m"(b[1]), [b2] "m"(b[2]), [b3] "m"(b[3]), [p1] "m"(P[1]), [p2] "m"(P[2]), [p3] "m"(P[3]) \
                : "cc");                                                       \
        r[0] = t0;                                                             \
        r[1] = t1;                                                             \
        r[2] = t2;                                                             \
        r[3] = t3;                                                             \
    }                                                                          \
    FE_X86_INLINE void subname(uint64_t r[4], const uint64_t a[4],             \
                               const uint64_t b[4])                            \
    {                                                                          \
        uint64_t t0 = a[0], t1 = a[1], t2 = a[2], t3 = a[3];                   \
        uint64_t m, m1, m2, m3;                                                \
        __asm__("subq %[b0], %[t0]\n\t"                                        \
                "sbbq %[b1], %[t1]\n\t"                                        \
                "sbbq %[b2], %[t2]\n\t"                                        \
                "sbbq %[b3], %[t3]\n\t"                                        \
                "sbbq %[m], %[m]\n\t"                                          \
                "movq %[p1], %[m1]\n\t"                                        \
                "movq %[p2], %[m2]\n\t"                                        \
                "movq %[p3], %[m3]\n\t"                                        \
                "andq %[m], %[m1]\n\t"                                         \
                "andq %[m], %[m2]\n\t"                                         \
                "andq %[m], %[m3]\n\t"                                         \
                "addq %[m], %[t0]\n\t"                                         \
                "adcq %[m1], %[t1]\n\t"                                        \
                "adcq %[m2], %[t2]\n\t"                                        \
                "adcq %[m3], %[t3]\n\t"                                        \
                : [t0] "+&r"(t0), [t1] "+&r"(t1), [t2] "+&r"(t2),              \
                  [t3] "+&r"(t3), [m] "=&r"(m), [m1] "=&r"(m1),                \
                  [m2] "=&r"(m2), [m3] "=&r"(m3)                               \
                : [b0] "m"(b[0]), [b1] "m"(b[1]), [b2] "m"(b[2]), [b3] "m"(b[3]), [p1] "m"(P[1]), [p2] "m"(P[2]), [p3] "m"(P[3]) \
                : "cc");                                                       \
        r[0] = t0;                                                             \
        r[1] = t1;                                                             \
        r[2] = t2;                                                             \
        r[3] = t3;                                                             \
    }

FE_DEFINE_MUL(fe_p256_mul_adx, cl_fe_p256_p, FE_RED_P256)
FE_DEFINE_SQR(fe_p256_sqr_adx, cl_fe_p256_p, FE_RED4_P256)
FE_DEFINE_ADDSUB(fe_p256_add_x86, fe_p256_sub_x86, cl_fe_p256_p)

FE_DEFINE_MUL(fe_sm2_mul_adx, cl_fe_sm2_p, FE_RED_SM2)
FE_DEFINE_SQR(fe_sm2_sqr_adx, cl_fe_sm2_p, FE_RED4_SM2)
FE_DEFINE_ADDSUB(fe_sm2_add_x86, fe_sm2_sub_x86, cl_fe_sm2_p)

#undef FE_DEFINE_MUL
#undef FE_DEFINE_SQR
#undef FE_DEFINE_ADDSUB
#undef FE_ROW
#undef FE_CSUB
#undef FE_RED_P256
#undef FE_RED_SM2
#undef FE_RED4_P256
#undef FE_RED4_SM2

#else
#define FE256_X86 0
#endif

#endif /* CRYPTOLIB_FE256_X86_H */
