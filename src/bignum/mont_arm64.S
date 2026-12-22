/*
 * cryptolib 256-bit Montgomery 乘：4×uint64 CIOS（AArch64）
 *
 * void cl_mont_mul256_adx(uint64_t r[4], const uint64_t a[4],
 *                         const uint64_t b[4], const uint64_t m[4],
 *                         uint64_t n0);
 *
 * AAPCS64: x0=r, x1=a, x2=b, x3=m, x4=n0
 *
 * 默认不启用（见 mont_adx.c）：独立函数的 bl/ret + x19–x24 保存
 * 慢于 mont_inline.h 的 always_inline CIOS（P-256 约 0.84×）。
 * -DCRYPTOLIB_ARM64_MONT_ASM 时供 bench 对比。
 *
 * 实现：a/b/m/n0 常驻；mul/umulh 与进位交织；条件减对齐 mont_inline。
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
 *   t0..t5 = x0..x5
 *   bi/u   = x6
 *   lo     = x7
 *   a0..a3 = x8..x11
 *   m0..m3 = x12..x15
 *   n0     = x16
 *   hi     = x17
 *   rp     = x19
 *   c      = x20
 *   b0..b3 = x21..x24
 */

.macro ACCUM_A_BI
    mul     x7, x8, x6
    umulh   x20, x8, x6
    adds    x0, x0, x7
    adc     x20, x20, xzr
    mul     x7, x9, x6
    umulh   x17, x9, x6
    adds    x1, x1, x7
    adc     x17, x17, xzr
    adds    x1, x1, x20
    adc     x20, x17, xzr
    mul     x7, x10, x6
    umulh   x17, x10, x6
    adds    x2, x2, x7
    adc     x17, x17, xzr
    adds    x2, x2, x20
    adc     x20, x17, xzr
    mul     x7, x11, x6
    umulh   x17, x11, x6
    adds    x3, x3, x7
    adc     x17, x17, xzr
    adds    x3, x3, x20
    adc     x20, x17, xzr
    adds    x4, x4, x20
    adc     x5, xzr, xzr
.endm

.macro REDUCE
    mul     x6, x0, x16
    mul     x7, x12, x6
    umulh   x20, x12, x6
    adds    xzr, x0, x7
    adc     x20, x20, xzr
    mul     x7, x13, x6
    umulh   x17, x13, x6
    adds    x7, x1, x7
    adc     x17, x17, xzr
    adds    x0, x7, x20
    adc     x20, x17, xzr
    mul     x7, x14, x6
    umulh   x17, x14, x6
    adds    x7, x2, x7
    adc     x17, x17, xzr
    adds    x1, x7, x20
    adc     x20, x17, xzr
    mul     x7, x15, x6
    umulh   x17, x15, x6
    adds    x7, x3, x7
    adc     x17, x17, xzr
    adds    x2, x7, x20
    adc     x20, x17, xzr
    adds    x3, x4, x20
    adc     x17, xzr, xzr
    add     x4, x5, x17
    mov     x5, xzr
.endm

.globl CL_ASM_SYM(cl_mont_mul256_adx)
#if !defined(__APPLE__)
.type cl_mont_mul256_adx, %function
#endif
CL_ASM_SYM(cl_mont_mul256_adx):
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    mov     x19, x0

    ldp     x8, x9, [x1]
    ldp     x10, x11, [x1, #16]
    ldp     x21, x22, [x2]
    ldp     x23, x24, [x2, #16]
    ldp     x12, x13, [x3]
    ldp     x14, x15, [x3, #16]
    mov     x16, x4

    mov     x0, xzr
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr

    mov     x6, x21
    ACCUM_A_BI
    REDUCE

    mov     x6, x22
    ACCUM_A_BI
    REDUCE

    mov     x6, x23
    ACCUM_A_BI
    REDUCE

    mov     x6, x24
    ACCUM_A_BI
    REDUCE

    cbnz    x4, .Lforce_sub
    mov     x6, x0
    mov     x7, x1
    mov     x17, x2
    mov     x20, x3
    subs    x6, x6, x12
    sbcs    x7, x7, x13
    sbcs    x17, x17, x14
    sbcs    x20, x20, x15
    b.cc    .Lstore_raw

    stp     x6, x7, [x19]
    stp     x17, x20, [x19, #16]
    b       .Lret

.Lforce_sub:
    subs    x0, x0, x12
    sbcs    x1, x1, x13
    sbcs    x2, x2, x14
    sbcs    x3, x3, x15
    stp     x0, x1, [x19]
    stp     x2, x3, [x19, #16]
    b       .Lret

.Lstore_raw:
    stp     x0, x1, [x19]
    stp     x2, x3, [x19, #16]

.Lret:
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x19, x20, [sp], #48
    ret

#if !defined(__APPLE__)
.size cl_mont_mul256_adx, .-cl_mont_mul256_adx
#endif

#endif
#endif

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
