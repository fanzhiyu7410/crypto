/*
 * cryptolib SM2 专用 Montgomery 乘/平方（AArch64）
 *
 * void fe_sm2_mul_mont_asm(uint64_t r[4], const uint64_t a[4],
 *                          const uint64_t b[4]);
 * void fe_sm2_sqr_mont_asm(uint64_t r[4], const uint64_t a[4]);
 *
 * p = 2^256 - 2^224 - 2^96 + 2^64 - 1，n0 = 1。约化公式见
 * fe256_sm2_mont.h：每步商 u 为最低肢，仅移位加减。
 * 结构与 fe256_p256_mont_arm64.S 一致。叶子函数，r 可与 a/b 同址。
 */
#if defined(__aarch64__)
#if defined(__GNUC__) || defined(__clang__)

.text
.align 4

#if defined(__APPLE__)
#define CL_ASM_SYM(name) _##name
#else
#define CL_ASM_SYM(name) name
#endif

/* x10..x13 = (u·p + u) / 2^64，u = x14，x8 = u<<32，x9 = u>>32 */
.macro sm2_quot
    subs    x10, x14, x8
    sbcs    x11, xzr, x9
    sbcs    x12, xzr, x8
    sbc     x13, x14, x9
.endm

/* 约化一步并累加 a·x3；进入时 x8/x9 已是 u 的移位 */
.macro sm2_red_mul
    sm2_quot
    adds    x14, x15, x10
    mul     x8, x4, x3
    adcs    x15, x16, x11
    mul     x9, x5, x3
    adcs    x16, x17, x12
    mul     x10, x6, x3
    adcs    x17, x19, x13
    mul     x11, x7, x3
    adc     x19, x20, xzr

    adds    x14, x14, x8
    umulh   x8, x4, x3
    adcs    x15, x15, x9
    umulh   x9, x5, x3
    adcs    x16, x16, x10
    umulh   x10, x6, x3
    adcs    x17, x17, x11
    umulh   x11, x7, x3
    adc     x19, x19, xzr
.endm

.macro sm2_addhi
    adds    x15, x15, x8
    lsl     x8, x14, #32
    adcs    x16, x16, x9
    lsr     x9, x14, #32
    adcs    x17, x17, x10
    adcs    x19, x19, x11
    adc     x20, xzr, xzr
.endm

/* (x19:x17:x16:x15:x14) 条件减 p 并写回 [x0] */
.macro sm2_final
    mov     x12, #0xffffffff00000000
    movn    x13, #1, lsl #32
    adds    x8, x14, #1
    sbcs    x9, x15, x12
    adcs    x10, x16, xzr           /* p2 = 2^64-1：t - p2 - !C = t + C */
    sbcs    x11, x17, x13
    sbcs    xzr, x19, xzr
    csel    x14, x14, x8, lo
    csel    x15, x15, x9, lo
    csel    x16, x16, x10, lo
    csel    x17, x17, x11, lo
    stp     x14, x15, [x0]
    stp     x16, x17, [x0, #16]
.endm

.globl CL_ASM_SYM(fe_sm2_mul_mont_asm)
CL_ASM_SYM(fe_sm2_mul_mont_asm):
    stp     x19, x20, [sp, #-16]!
    ldp     x4, x5, [x1]
    ldp     x6, x7, [x1, #16]
    ldr     x3, [x2]

    mul     x14, x4, x3
    umulh   x8, x4, x3
    mul     x15, x5, x3
    umulh   x9, x5, x3
    mul     x16, x6, x3
    umulh   x10, x6, x3
    mul     x17, x7, x3
    umulh   x11, x7, x3

    ldr     x3, [x2, #8]
    adds    x15, x15, x8
    lsl     x8, x14, #32
    adcs    x16, x16, x9
    lsr     x9, x14, #32
    adcs    x17, x17, x10
    adc     x19, xzr, x11
    mov     x20, xzr

    sm2_red_mul
    ldr     x3, [x2, #16]
    sm2_addhi
    sm2_red_mul
    ldr     x3, [x2, #24]
    sm2_addhi
    sm2_red_mul
    sm2_addhi

    sm2_quot
    adds    x14, x15, x10
    adcs    x15, x16, x11
    adcs    x16, x17, x12
    adcs    x17, x19, x13
    adc     x19, x20, xzr

    sm2_final
    ldp     x19, x20, [sp], #16
    ret

/* 4 肢窗口内约化一步；结果 < 2^256，无进位输出 */
.macro sm2_red4
    lsl     x8, x14, #32
    lsr     x9, x14, #32
    sm2_quot
    adds    x14, x15, x10
    adcs    x15, x16, x11
    adcs    x16, x17, x12
    adc     x17, x13, xzr
.endm

.globl CL_ASM_SYM(fe_sm2_sqr_mont_asm)
CL_ASM_SYM(fe_sm2_sqr_mont_asm):
    stp     x19, x20, [sp, #-16]!
    ldp     x4, x5, [x1]
    ldp     x6, x7, [x1, #16]

    mul     x15, x5, x4
    umulh   x9, x5, x4
    mul     x16, x6, x4
    umulh   x10, x6, x4
    mul     x17, x7, x4
    umulh   x19, x7, x4

    adds    x16, x16, x9
    mul     x8, x6, x5
    umulh   x9, x6, x5
    adcs    x17, x17, x10
    mul     x10, x7, x5
    umulh   x11, x7, x5
    adc     x19, x19, xzr

    mul     x20, x7, x6
    umulh   x1, x7, x6

    adds    x9, x9, x10
    mul     x14, x4, x4
    adc     x10, x11, xzr

    adds    x17, x17, x8
    umulh   x4, x4, x4
    adcs    x19, x19, x9
    mul     x9, x5, x5
    adcs    x20, x20, x10
    umulh   x5, x5, x5
    adc     x1, x1, xzr

    adds    x15, x15, x15
    mul     x10, x6, x6
    adcs    x16, x16, x16
    umulh   x6, x6, x6
    adcs    x17, x17, x17
    mul     x11, x7, x7
    adcs    x19, x19, x19
    umulh   x7, x7, x7
    adcs    x20, x20, x20
    adcs    x1, x1, x1
    adc     x2, xzr, xzr

    adds    x15, x15, x4
    adcs    x16, x16, x9
    adcs    x17, x17, x5
    adcs    x19, x19, x10
    adcs    x20, x20, x6
    adcs    x1, x1, x11
    adc     x2, x2, x7

    sm2_red4
    sm2_red4
    sm2_red4
    sm2_red4

    adds    x14, x14, x19
    adcs    x15, x15, x20
    adcs    x16, x16, x1
    adcs    x17, x17, x2
    adc     x19, xzr, xzr

    sm2_final
    ldp     x19, x20, [sp], #16
    ret

#endif /* GNUC/clang */
#endif /* aarch64 */

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
