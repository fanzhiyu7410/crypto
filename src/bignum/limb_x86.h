#ifndef CRYPTOLIB_LIMB_X86_H
#define CRYPTOLIB_LIMB_X86_H

/*
 * x86-64 的 6 / 9 肢进位链（P-384 / P-521）。GCC 对 __int128 循环生成的
 * 借位代码很差，这里直接写 adc/sbb，条件选择用 cmov，无分支。
 */
#include <stdint.h>

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define CL_LIMB_X86 1

#define CL_L_INLINE static inline __attribute__((always_inline))
#define CL_L_OP(op, p, i) op " 8*" #i "(%[" #p "]), %[d" #i "]\n\t"
#define CL_L_REST6(op, p)                                                      \
    CL_L_OP(op, p, 1) CL_L_OP(op, p, 2) CL_L_OP(op, p, 3) CL_L_OP(op, p, 4)    \
    CL_L_OP(op, p, 5)
#define CL_L_REST9(op, p)                                                      \
    CL_L_REST6(op, p) CL_L_OP(op, p, 6) CL_L_OP(op, p, 7) CL_L_OP(op, p, 8)
#define CL_L_OUT6                                                              \
    [d0] "+&r"(d0), [d1] "+&r"(d1), [d2] "+&r"(d2), [d3] "+&r"(d3),            \
        [d4] "+&r"(d4), [d5] "+&r"(d5)
#define CL_L_OUT9 CL_L_OUT6, [d6] "+&r"(d6), [d7] "+&r"(d7), [d8] "+&r"(d8)
#define CL_L_LOAD6(a)                                                          \
    uint64_t d0 = (a)[0], d1 = (a)[1], d2 = (a)[2], d3 = (a)[3], d4 = (a)[4],  \
             d5 = (a)[5]
#define CL_L_LOAD9(a)                                                          \
    CL_L_LOAD6(a);                                                             \
    uint64_t d6 = (a)[6], d7 = (a)[7], d8 = (a)[8]
#define CL_L_STORE6(r)                                                         \
    (r)[0] = d0, (r)[1] = d1, (r)[2] = d2, (r)[3] = d3, (r)[4] = d4,           \
    (r)[5] = d5
#define CL_L_STORE9(r)                                                         \
    CL_L_STORE6(r), (r)[6] = d6, (r)[7] = d7, (r)[8] = d8

#define CL_L_DEF(N)                                                            \
    /* r = a + b，返回进位 */                                                  \
    CL_L_INLINE uint64_t cl_add##N(uint64_t *r, const uint64_t *a,             \
                                   const uint64_t *b)                          \
    {                                                                          \
        CL_L_LOAD##N(a);                                                       \
        uint64_t c = 0;                                                        \
        __asm__(CL_L_OP("addq", b, 0) CL_L_REST##N("adcq", b)                  \
                "adcq $0, %[c]"                                                \
                : CL_L_OUT##N, [c] "+&r"(c)                                    \
                : [b] "r"(b), "m"(*(const uint64_t(*)[N])b)                    \
                : "cc");                                                       \
        CL_L_STORE##N(r);                                                      \
        return c;                                                              \
    }                                                                          \
    /* r = a - b，有借位时返回全 1，否则 0 */                                  \
    CL_L_INLINE uint64_t cl_sub##N(uint64_t *r, const uint64_t *a,             \
                                   const uint64_t *b)                          \
    {                                                                          \
        CL_L_LOAD##N(a);                                                       \
        uint64_t c = 0;                                                        \
        __asm__(CL_L_OP("subq", b, 0) CL_L_REST##N("sbbq", b)                  \
                "sbbq $0, %[c]"                                                \
                : CL_L_OUT##N, [c] "+&r"(c)                                    \
                : [b] "r"(b), "m"(*(const uint64_t(*)[N])b)                    \
                : "cc");                                                       \
        CL_L_STORE##N(r);                                                      \
        return c;                                                              \
    }                                                                          \
    /* hi:t < 2m，r = hi:t mod m */                                            \
    CL_L_INLINE void cl_csub##N(uint64_t *r, const uint64_t *t, uint64_t hi,   \
                                const uint64_t *m)                             \
    {                                                                          \
        CL_L_LOAD##N(t);                                                       \
        __asm__(CL_L_OP("subq", m, 0) CL_L_REST##N("sbbq", m)                  \
                "sbbq $0, %[c]\n\t"                                            \
                CL_L_OP("cmovcq", t, 0) CL_L_REST##N("cmovcq", t)              \
                : CL_L_OUT##N, [c] "+&r"(hi)                                   \
                : [m] "r"(m), [t] "r"(t), "m"(*(const uint64_t(*)[N])m),       \
                  "m"(*(const uint64_t(*)[N])t)                                \
                : "cc");                                                       \
        CL_L_STORE##N(r);                                                      \
    }

CL_L_DEF(6)
CL_L_DEF(9)

#endif /* x86-64 */

#endif /* CRYPTOLIB_LIMB_X86_H */
