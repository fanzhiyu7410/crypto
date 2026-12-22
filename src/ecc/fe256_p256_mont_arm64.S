/*
 * cryptolib P-256 专用 Montgomery 乘（AArch64）
 *
 * void fe_p256_mul_mont_asm(uint64_t r[4], const uint64_t a[4],
 *                           const uint64_t b[4]);
 *
 * 算法同 fe256_p256_mont.h（n0=1 幻方约化）。叶子函数：a[] 常驻 x4–x7，
 * 累加器 x14–x20；不保存 callee-saved（除约定外全调用者保存临时）。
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

/* poly1 / poly3 for conditional subtract */
#define POLY1 0x00000000ffffffff
#define POLY3 0xffffffff00000001

.globl CL_ASM_SYM(fe_p256_mul_mont_asm)
CL_ASM_SYM(fe_p256_mul_mont_asm):
    /* x0=r, x1=a, x2=b；x19/x20 为 callee-saved */
    stp     x19, x20, [sp, #-16]!
    ldp     x4, x5, [x1]
    ldp     x6, x7, [x1, #16]
    ldr     x3, [x2]                /* b[0] */

    mul     x14, x4, x3
    umulh   x8, x4, x3
    mul     x15, x5, x3
    umulh   x9, x5, x3
    mul     x16, x6, x3
    umulh   x10, x6, x3
    mul     x17, x7, x3
    umulh   x11, x7, x3

    ldr     x3, [x2, #8]            /* b[1] */
    adds    x15, x15, x8
    lsl     x8, x14, #32
    adcs    x16, x16, x9
    lsr     x9, x14, #32
    adcs    x17, x17, x10
    adc     x19, xzr, x11
    mov     x20, xzr

    /* ---- reduce + accum b[1] ---- */
    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    mul     x8, x4, x3
    adcs    x15, x16, x9
    mul     x9, x5, x3
    adcs    x16, x17, x10
    mul     x10, x6, x3
    adcs    x17, x19, x11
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

    ldr     x3, [x2, #16]           /* b[2] */
    adds    x15, x15, x8
    lsl     x8, x14, #32
    adcs    x16, x16, x9
    lsr     x9, x14, #32
    adcs    x17, x17, x10
    adcs    x19, x19, x11
    adc     x20, xzr, xzr

    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    mul     x8, x4, x3
    adcs    x15, x16, x9
    mul     x9, x5, x3
    adcs    x16, x17, x10
    mul     x10, x6, x3
    adcs    x17, x19, x11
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

    ldr     x3, [x2, #24]           /* b[3] */
    adds    x15, x15, x8
    lsl     x8, x14, #32
    adcs    x16, x16, x9
    lsr     x9, x14, #32
    adcs    x17, x17, x10
    adcs    x19, x19, x11
    adc     x20, xzr, xzr

    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    mul     x8, x4, x3
    adcs    x15, x16, x9
    mul     x9, x5, x3
    adcs    x16, x17, x10
    mul     x10, x6, x3
    adcs    x17, x19, x11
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

    adds    x15, x15, x8
    lsl     x8, x14, #32
    adcs    x16, x16, x9
    lsr     x9, x14, #32
    adcs    x17, x17, x10
    adcs    x19, x19, x11
    adc     x20, xzr, xzr

    /* last reduction */
    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    adcs    x15, x16, x9
    adcs    x16, x17, x10
    adcs    x17, x19, x11
    adc     x19, x20, xzr

    /* conditional subtract p；POLY3=0xffffffff00000001 */
    mov     x12, #POLY1
    mov     x13, #1
    movk    x13, #0xffff, lsl #32
    movk    x13, #0xffff, lsl #48
    adds    x8, x14, #1
    sbcs    x9, x15, x12
    sbcs    x10, x16, xzr
    sbcs    x11, x17, x13
    sbcs    xzr, x19, xzr
    csel    x14, x14, x8, lo
    csel    x15, x15, x9, lo
    csel    x16, x16, x10, lo
    csel    x17, x17, x11, lo
    stp     x14, x15, [x0]
    stp     x16, x17, [x0, #16]
    ldp     x19, x20, [sp], #16
    ret

/*
 * void fe_p256_sqr_mont_asm(uint64_t r[4], const uint64_t a[4]);
 * 专用平方：先算上三角×2 + 对角，再 4 次 n0=1 幻方约化。
 */
.globl CL_ASM_SYM(fe_p256_sqr_mont_asm)
CL_ASM_SYM(fe_p256_sqr_mont_asm):
    /* x0=r, x1=a；callee-saved: x19-x20；acc6/acc7 复用 x1/x2 */
    stp     x19, x20, [sp, #-16]!
    ldp     x4, x5, [x1]
    ldp     x6, x7, [x1, #16]

    mul     x15, x5, x4             /* acc1 = a1*a0 */
    umulh   x9, x5, x4
    mul     x16, x6, x4             /* acc2 = a2*a0 */
    umulh   x10, x6, x4
    mul     x17, x7, x4             /* acc3 = a3*a0 */
    umulh   x19, x7, x4             /* acc4 */

    adds    x16, x16, x9
    mul     x8, x6, x5              /* t0 = a2*a1 */
    umulh   x9, x6, x5
    adcs    x17, x17, x10
    mul     x10, x7, x5             /* t2 = a3*a1 */
    umulh   x11, x7, x5
    adc     x19, x19, xzr

    mul     x20, x7, x6             /* acc5 = a3*a2 */
    umulh   x1, x7, x6              /* acc6 (reuse x1) */

    adds    x9, x9, x10
    mul     x14, x4, x4             /* acc0 = a0^2 */
    adc     x10, x11, xzr

    adds    x17, x17, x8
    umulh   x4, x4, x4              /* a0 hi → later into acc1 */
    adcs    x19, x19, x9
    mul     x9, x5, x5              /* t1 = a1^2 */
    adcs    x20, x20, x10
    umulh   x5, x5, x5
    adc     x1, x1, xzr

    adds    x15, x15, x15           /* *2 off-diagonal */
    mul     x10, x6, x6
    adcs    x16, x16, x16
    umulh   x6, x6, x6
    adcs    x17, x17, x17
    mul     x11, x7, x7
    adcs    x19, x19, x19
    umulh   x7, x7, x7
    adcs    x20, x20, x20
    adcs    x1, x1, x1
    adc     x2, xzr, xzr            /* acc7 */

    adds    x15, x15, x4            /* + diagonal hi/lo */
    adcs    x16, x16, x9
    adcs    x17, x17, x5
    adcs    x19, x19, x10
    adcs    x20, x20, x6
    lsl     x8, x14, #32
    adcs    x1, x1, x11
    lsr     x9, x14, #32
    adc     x2, x2, x7

    /* 4× reduction steps */
    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    adcs    x15, x16, x9
    lsl     x8, x14, #32
    adcs    x16, x17, x10
    lsr     x9, x14, #32
    adc     x17, x11, xzr

    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    adcs    x15, x16, x9
    lsl     x8, x14, #32
    adcs    x16, x17, x10
    lsr     x9, x14, #32
    adc     x17, x11, xzr

    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    adcs    x15, x16, x9
    lsl     x8, x14, #32
    adcs    x16, x17, x10
    lsr     x9, x14, #32
    adc     x17, x11, xzr

    subs    x10, x14, x8
    sbc     x11, x14, x9
    adds    x14, x15, x8
    adcs    x15, x16, x9
    adcs    x16, x17, x10
    adc     x17, x11, xzr

    adds    x14, x14, x19
    adcs    x15, x15, x20
    adcs    x16, x16, x1
    adcs    x17, x17, x2
    adc     x19, xzr, xzr

    mov     x12, #POLY1
    mov     x13, #1
    movk    x13, #0xffff, lsl #32
    movk    x13, #0xffff, lsl #48
    adds    x8, x14, #1
    sbcs    x9, x15, x12
    sbcs    x10, x16, xzr
    sbcs    x11, x17, x13
    sbcs    xzr, x19, xzr
    csel    x14, x14, x8, lo
    csel    x15, x15, x9, lo
    csel    x16, x16, x10, lo
    csel    x17, x17, x11, lo
    stp     x14, x15, [x0]
    stp     x16, x17, [x0, #16]
    ldp     x19, x20, [sp], #16
    ret

#endif /* GNUC/clang */
#endif /* aarch64 */

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
