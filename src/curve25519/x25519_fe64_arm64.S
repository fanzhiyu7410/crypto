/*
 * X25519 fe64 域乘/平方（AArch64）
 *   void cl_fe64_mul_arm(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]);
 *   void cl_fe64_sqr_arm(uint64_t r[4], const uint64_t a[4]);
 * 学校书 4×4 → 8 肢，再 *38 折高半 + 二次 fold（对齐 C c_fe64_reduce8）。
 * 注意：Darwin 上 x18 为平台保留寄存器，禁止使用。
 */
#if defined(__aarch64__)
#if defined(__GNUC__) || defined(__clang__)

.text
.arch armv8-a
.align 4

#if defined(__APPLE__)
#define CL_ASM_SYM(name) _##name
#else
#define CL_ASM_SYM(name) name
#endif

/*
 * REDUCE8：t0..t7 在 x11..x17,x23；结果写 [x0]
 * 临时：x1-x4
 */
.macro FE64_REDUCE8
    mov     x1, #38
    mul     x2, x15, x1            /* t4*38 */
    umulh   x3, x15, x1
    adds    x11, x11, x2
    adc     x3, x3, xzr
    mul     x2, x16, x1            /* t5*38 */
    umulh   x4, x16, x1
    adds    x12, x12, x2
    adc     x4, x4, xzr
    adds    x12, x12, x3
    adc     x4, x4, xzr
    mul     x2, x17, x1            /* t6*38 */
    umulh   x3, x17, x1
    adds    x13, x13, x2
    adc     x3, x3, xzr
    adds    x13, x13, x4
    adc     x3, x3, xzr
    mul     x2, x23, x1            /* t7*38（x23，非 x18） */
    umulh   x4, x23, x1
    adds    x14, x14, x2
    adc     x4, x4, xzr
    adds    x14, x14, x3
    adc     x4, x4, xzr
    /* fold38 */
    mul     x2, x4, x1
    umulh   x3, x4, x1
    adds    x11, x11, x2
    adcs    x12, x12, x3
    adcs    x13, x13, xzr
    adc     x14, x14, xzr
    cset    x4, cs
    neg     x2, x4
    mov     x3, #38
    and     x2, x2, x3
    adds    x11, x11, x2
    adcs    x12, x12, xzr
    adcs    x13, x13, xzr
    adc     x14, x14, xzr
    stp     x11, x12, [x0]
    stp     x13, x14, [x0, #16]
.endm

.globl CL_ASM_SYM(cl_fe64_mul_arm)
#if !defined(__APPLE__)
.type CL_ASM_SYM(cl_fe64_mul_arm), %function
#endif
CL_ASM_SYM(cl_fe64_mul_arm):
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    ldp     x3, x4, [x1]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2]
    ldp     x9, x10, [x2, #16]
    mov     x19, x0

    /* row a0 → t0..t4 = x11..x15 */
    mul     x11, x3, x7
    umulh   x12, x3, x7
    mul     x1, x3, x8
    umulh   x2, x3, x8
    adds    x12, x12, x1
    adc     x13, x2, xzr
    mul     x1, x3, x9
    umulh   x2, x3, x9
    adds    x13, x13, x1
    adc     x14, x2, xzr
    mul     x1, x3, x10
    umulh   x2, x3, x10
    adds    x14, x14, x1
    adc     x15, x2, xzr

    /* row a1 */
    mul     x1, x4, x7
    umulh   x2, x4, x7
    adds    x12, x12, x1
    adc     x20, x2, xzr
    mul     x1, x4, x8
    umulh   x2, x4, x8
    adds    x13, x13, x1
    adc     x21, x2, xzr
    adds    x13, x13, x20
    adc     x21, x21, xzr
    mul     x1, x4, x9
    umulh   x2, x4, x9
    adds    x14, x14, x1
    adc     x20, x2, xzr
    adds    x14, x14, x21
    adc     x20, x20, xzr
    mul     x1, x4, x10
    umulh   x2, x4, x10
    adds    x15, x15, x1
    adc     x16, x2, xzr
    adds    x15, x15, x20
    adc     x16, x16, xzr

    /* row a2 */
    mul     x1, x5, x7
    umulh   x2, x5, x7
    adds    x13, x13, x1
    adc     x20, x2, xzr
    mul     x1, x5, x8
    umulh   x2, x5, x8
    adds    x14, x14, x1
    adc     x21, x2, xzr
    adds    x14, x14, x20
    adc     x21, x21, xzr
    mul     x1, x5, x9
    umulh   x2, x5, x9
    adds    x15, x15, x1
    adc     x20, x2, xzr
    adds    x15, x15, x21
    adc     x20, x20, xzr
    mul     x1, x5, x10
    umulh   x2, x5, x10
    adds    x16, x16, x1
    adc     x17, x2, xzr
    adds    x16, x16, x20
    adc     x17, x17, xzr

    /* row a3 */
    mul     x1, x6, x7
    umulh   x2, x6, x7
    adds    x14, x14, x1
    adc     x20, x2, xzr
    mul     x1, x6, x8
    umulh   x2, x6, x8
    adds    x15, x15, x1
    adc     x21, x2, xzr
    adds    x15, x15, x20
    adc     x21, x21, xzr
    mul     x1, x6, x9
    umulh   x2, x6, x9
    adds    x16, x16, x1
    adc     x20, x2, xzr
    adds    x16, x16, x21
    adc     x20, x20, xzr
    mul     x1, x6, x10
    umulh   x2, x6, x10
    adds    x17, x17, x1
    adc     x23, x2, xzr           /* t7 in x23 */
    adds    x17, x17, x20
    adc     x23, x23, xzr

    mov     x0, x19
    FE64_REDUCE8

    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ret
#if !defined(__APPLE__)
.size CL_ASM_SYM(cl_fe64_mul_arm), .-CL_ASM_SYM(cl_fe64_mul_arm)
#endif

.globl CL_ASM_SYM(cl_fe64_sqr_arm)
#if !defined(__APPLE__)
.type CL_ASM_SYM(cl_fe64_sqr_arm), %function
#endif
CL_ASM_SYM(cl_fe64_sqr_arm):
    stp     x19, x20, [sp, #-32]!
    stp     x21, x23, [sp, #16]

    ldp     x3, x4, [x1]
    ldp     x5, x6, [x1, #16]
    mov     x19, x0

    /* 交叉 → x12..x17 */
    mul     x12, x3, x4
    umulh   x13, x3, x4
    mul     x1, x3, x5
    umulh   x2, x3, x5
    adds    x13, x13, x1
    adc     x14, x2, xzr
    mul     x1, x3, x6
    umulh   x2, x3, x6
    adds    x14, x14, x1
    adc     x15, x2, xzr
    mul     x1, x4, x5
    umulh   x2, x4, x5
    adds    x14, x14, x1
    adc     x20, x2, xzr
    adds    x15, x15, x20
    adc     x16, xzr, xzr
    mul     x1, x4, x6
    umulh   x2, x4, x6
    adds    x15, x15, x1
    adc     x20, x2, xzr
    adds    x16, x16, x20
    adc     x17, xzr, xzr
    mul     x1, x5, x6
    umulh   x2, x5, x6
    adds    x16, x16, x1
    adc     x17, x17, x2

    /* ×2 */
    adds    x12, x12, x12
    adcs    x13, x13, x13
    adcs    x14, x14, x14
    adcs    x15, x15, x15
    adcs    x16, x16, x16
    adcs    x17, x17, x17
    adc     x23, xzr, xzr          /* t7 */

    /* a0^2 */
    mul     x11, x3, x3
    umulh   x1, x3, x3
    adds    x12, x12, x1
    adcs    x13, x13, xzr
    adcs    x14, x14, xzr
    adcs    x15, x15, xzr
    adcs    x16, x16, xzr
    adcs    x17, x17, xzr
    adc     x23, x23, xzr

    /* a1^2 */
    mul     x1, x4, x4
    umulh   x2, x4, x4
    adds    x13, x13, x1
    adcs    x14, x14, x2
    adcs    x15, x15, xzr
    adcs    x16, x16, xzr
    adcs    x17, x17, xzr
    adc     x23, x23, xzr

    /* a2^2 */
    mul     x1, x5, x5
    umulh   x2, x5, x5
    adds    x15, x15, x1
    adcs    x16, x16, x2
    adcs    x17, x17, xzr
    adc     x23, x23, xzr

    /* a3^2 */
    mul     x1, x6, x6
    umulh   x2, x6, x6
    adds    x17, x17, x1
    adc     x23, x23, x2

    mov     x0, x19
    FE64_REDUCE8

    ldp     x21, x23, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
#if !defined(__APPLE__)
.size CL_ASM_SYM(cl_fe64_sqr_arm), .-CL_ASM_SYM(cl_fe64_sqr_arm)
#endif

#endif
#endif

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
