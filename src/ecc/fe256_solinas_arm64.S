/*
 * cryptolib P-256 / SM2 Solinas 域乘域平方（AArch64）
 *
 * void fe256_sol_mul_mod_p(uint64_t r[4], const uint64_t a[4],
 *                          const uint64_t b[4], const uint64_t mod[4],
 *                          int is_sm2);
 * void fe256_sol_sqr_mod_p(uint64_t r[4], const uint64_t a[4],
 *                          const uint64_t mod[4], int is_sm2);
 *
 * AAPCS64:
 *   mul: x0=r, x1=a, x2=b, x3=mod, w4=is_sm2
 *   sqr: x0=r, x1=a, x2=mod, w3=is_sm2
 *
 * 叶子函数：512 位乘积全程驻留寄存器，reduce 内联。
 * 保存 x19–x28（reduce 需要大量临时寄存器）。
 *
 * REDUCE 宏约定：z[0..7] 在 x12..x19，is_sm2 在 w2，mod 指针在 x3，
 * r 指针在 x0；sqr 入口先做寄存器搬移（x2→x3、w3→w2、z 平移）。
 * 注意：不能把 is_sm2 放 w4 —— REDUCE 开头的 ubfx 块会写 x4..x11。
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

/* ---- c0 = 2^256 − p（低位在前） ---- */
.Lc0_p256:
    .quad 0x0000000000000001, 0xFFFFFFFF00000000
    .quad 0xFFFFFFFFFFFFFFFF, 0x00000000FFFFFFFE
.Lc0_sm2:
    .quad 0x0000000000000001, 0x00000000FFFFFFFF
    .quad 0x0000000000000000, 0x0000000100000000

/* ======================================================================
 * REDUCE 宏
 *   输入: z[0..7] 在 x12..x19, is_sm2 在 w2, mod 指针在 x3, r 指针在 x0
 *   输出: r[0..3] 已写入 [x0]
 *   clobber: x4..x28（调用方已保存）
 * ====================================================================== */
.macro REDUCE
    /* ---- 1. 拆 32 位字 ---- */
    ubfx    x4,  x12, #0,  #32       /* acc[0] */
    ubfx    x5,  x12, #32, #32       /* acc[1] */
    ubfx    x6,  x13, #0,  #32       /* acc[2] */
    ubfx    x7,  x13, #32, #32       /* acc[3] */
    ubfx    x8,  x14, #0,  #32       /* acc[4] */
    ubfx    x9,  x14, #32, #32       /* acc[5] */
    ubfx    x10, x15, #0,  #32       /* acc[6] */
    ubfx    x11, x15, #32, #32       /* acc[7] */
    ubfx    x20, x16, #0,  #32       /* w8  */
    ubfx    x21, x16, #32, #32       /* w9  */
    ubfx    x22, x17, #0,  #32       /* w10 */
    ubfx    x23, x17, #32, #32       /* w11 */
    ubfx    x24, x18, #0,  #32       /* w12 */
    ubfx    x25, x18, #32, #32       /* w13 */
    ubfx    x26, x19, #0,  #32       /* w14 */
    ubfx    x27, x19, #32, #32       /* w15 */

    /* ---- 2. 配方折叠 ---- */
    cbnz    w2, .Lsm2_recipe\@
    /* P-256 */
    add     x4,  x4,  x20
    add     x4,  x4,  x21
    sub     x4,  x4,  x23
    sub     x4,  x4,  x24
    sub     x4,  x4,  x25
    sub     x4,  x4,  x26
    add     x5,  x5,  x21
    add     x5,  x5,  x22
    sub     x5,  x5,  x24
    sub     x5,  x5,  x25
    sub     x5,  x5,  x26
    sub     x5,  x5,  x27
    add     x6,  x6,  x22
    add     x6,  x6,  x23
    sub     x6,  x6,  x25
    sub     x6,  x6,  x26
    sub     x6,  x6,  x27
    sub     x7,  x7,  x20
    sub     x7,  x7,  x21
    add     x7,  x7,  x23, lsl #1
    add     x7,  x7,  x24, lsl #1
    add     x7,  x7,  x25
    sub     x7,  x7,  x27
    sub     x8,  x8,  x21
    sub     x8,  x8,  x22
    add     x8,  x8,  x24, lsl #1
    add     x8,  x8,  x25, lsl #1
    add     x8,  x8,  x26
    sub     x9,  x9,  x22
    sub     x9,  x9,  x23
    add     x9,  x9,  x25, lsl #1
    add     x9,  x9,  x26, lsl #1
    add     x9,  x9,  x27
    sub     x10, x10, x20
    sub     x10, x10, x21
    add     x10, x10, x25
    add     x10, x10, x26
    add     x10, x10, x26, lsl #1
    add     x10, x10, x27, lsl #1
    add     x11, x11, x20
    sub     x11, x11, x22
    sub     x11, x11, x23
    sub     x11, x11, x24
    sub     x11, x11, x25
    add     x11, x11, x27, lsl #1
    add     x11, x11, x27
    b       .Lrecipe_done\@
.Lsm2_recipe\@:
    add     x4,  x4,  x20
    add     x4,  x4,  x21
    add     x4,  x4,  x22
    add     x4,  x4,  x23
    add     x4,  x4,  x24
    add     x4,  x4,  x25, lsl #1
    add     x4,  x4,  x26, lsl #1
    add     x4,  x4,  x27, lsl #1
    add     x5,  x5,  x21
    add     x5,  x5,  x22
    add     x5,  x5,  x23
    add     x5,  x5,  x24
    add     x5,  x5,  x25
    add     x5,  x5,  x26, lsl #1
    add     x5,  x5,  x27, lsl #1
    sub     x6,  x6,  x20
    sub     x6,  x6,  x21
    sub     x6,  x6,  x25
    sub     x6,  x6,  x26
    add     x7,  x7,  x20
    add     x7,  x7,  x23
    add     x7,  x7,  x24
    add     x7,  x7,  x25, lsl #1
    add     x7,  x7,  x26
    add     x7,  x7,  x27
    add     x8,  x8,  x21
    add     x8,  x8,  x24
    add     x8,  x8,  x25
    add     x8,  x8,  x26, lsl #1
    add     x8,  x8,  x27
    add     x9,  x9,  x22
    add     x9,  x9,  x25
    add     x9,  x9,  x26
    add     x9,  x9,  x27, lsl #1
    add     x10, x10, x23
    add     x10, x10, x26
    add     x10, x10, x27
    add     x11, x11, x20
    add     x11, x11, x21
    add     x11, x11, x22
    add     x11, x11, x23
    add     x11, x11, x24, lsl #1
    add     x11, x11, x25, lsl #1
    add     x11, x11, x26, lsl #1
    add     x11, x11, x27, lsl #1
    add     x11, x11, x27
.Lrecipe_done\@:

    /* ---- 3. 32 位带符号进位传播 → V[0..3] + carry ----
     * 关键：把 asr 折进下一条 adds 的移位操作数，省掉独立的 asr；
     * 低 32 位用 `mov Wd, Wn`（32 位写入自动清零高 32 位）、高 32 位用
     * `orr ..., lsl #32`（左移自动丢掉高位），从而去掉 and 掩码。
     * V[0..3] 起始值无需清零 —— 第一次 `mov Wd, Wn` 已整寄存器写入。 */
    mov     x16, xzr
    adds    x17, x4,  x16
    mov     w12, w17
    adds    x17, x5,  x17, asr #32
    orr     x12, x12, x17, lsl #32
    adds    x17, x6,  x17, asr #32
    mov     w13, w17
    adds    x17, x7,  x17, asr #32
    orr     x13, x13, x17, lsl #32
    adds    x17, x8,  x17, asr #32
    mov     w14, w17
    adds    x17, x9,  x17, asr #32
    orr     x14, x14, x17, lsl #32
    adds    x17, x10, x17, asr #32
    mov     w15, w17
    adds    x17, x11, x17, asr #32
    orr     x15, x15, x17, lsl #32
    asr     x16, x17, #32

    /* ---- 4. u = V + carry·c0（320 位） ----
     * kc = |carry|（neg + cmp + csel），用无符号 mul/umulh 求 kc·c0，
     * 再按 carry 符号选加 / 减。
     * 注意：不能用 smulh 直接算带符号的 carry·c0 —— 后面的 adds/adcs
     * 传播的是无符号进位，而 hi 为负时两者不等价（会多出 2^64 的进位）。 */
    mov     x4,  x12               /* u[0] = V[0] */
    mov     x5,  x13               /* u[1] = V[1] */
    mov     x6,  x14               /* u[2] = V[2] */
    mov     x7,  x15               /* u[3] = V[3] */
    mov     x8,  xzr               /* u[4] = 0 */
    cbz     x16, .Lnorm\@          /* carry == 0 → 直接归一化 */

    /* kc = |carry|（用 neg+cmp+csel，语义无歧义；csneg 的取反/取负语义易错） */
    neg     x17, x16
    cmp     x16, #0
    csel    x17, x16, x17, ge

    /* 加载 c0 表（x19 已不用，可复用为指针） */
    cbnz    w2, .Lc0_sm2_sel\@
#if defined(__APPLE__)
    adrp    x19, .Lc0_p256@PAGE
    add     x19, x19, .Lc0_p256@PAGEOFF
#else
    adrp    x19, .Lc0_p256
    add     x19, x19, :lo12:.Lc0_p256
#endif
    b       .Lc0_loaded\@
.Lc0_sm2_sel\@:
#if defined(__APPLE__)
    adrp    x19, .Lc0_sm2@PAGE
    add     x19, x19, .Lc0_sm2@PAGEOFF
#else
    adrp    x19, .Lc0_sm2
    add     x19, x19, :lo12:.Lc0_sm2
#endif
.Lc0_loaded\@:
    ldp     x20, x21, [x19]
    ldp     x22, x23, [x19, #16]

    /* add[0..4] = kc × c0（320 位，逐字进位） */
    mul     x24, x17, x20          /* add[0] = lo(kc·c0[0]) */
    umulh   x25, x17, x20          /* cy = hi(kc·c0[0]) */
    mul     x26, x17, x21          /* lo(kc·c0[1]) */
    umulh   x27, x17, x21          /* hi(kc·c0[1]) */
    adds    x26, x26, x25
    adcs    x27, x27, xzr
    /* x24=add[0], x26=add[1], x27=cy */
    mov     x25, x26               /* save add[1] */
    mul     x26, x17, x22          /* lo(kc·c0[2]) */
    umulh   x28, x17, x22          /* hi(kc·c0[2]) */
    adds    x26, x26, x27
    adcs    x28, x28, xzr
    /* x24=add[0], x25=add[1], x26=add[2], x28=cy */
    mov     x27, x26               /* save add[2] */
    mul     x26, x17, x23          /* lo(kc·c0[3]) */
    umulh   x19, x17, x23          /* hi(kc·c0[3])，x19 已释放 */
    adds    x26, x26, x28
    adcs    x19, x19, xzr
    /* x24=add[0], x25=add[1], x27=add[2], x26=add[3], x19=add[4] */

    /* 按 carry 符号选加 / 减 */
    tbnz    x16, #63, .Lsub_c0\@

    /* carry > 0: u = V + add */
    adds    x4,  x4,  x24
    adcs    x5,  x5,  x25
    adcs    x6,  x6,  x27
    adcs    x7,  x7,  x26
    adcs    x8,  x8,  x19
    b       .Lnorm\@

.Lsub_c0\@:
    /* carry < 0: u = V − add */
    subs    x4,  x4,  x24
    sbcs    x5,  x5,  x25
    sbcs    x6,  x6,  x27
    sbcs    x7,  x7,  x26
    sbc     x8,  x8,  x19

/* ---- 5. 归一化到 [0, mod) ---- */
.Lnorm\@:
    ldp     x12, x13, [x3]
    ldp     x14, x15, [x3, #16]
.Lnorm_loop\@:
    tbz     x8, #63, .Lnot_neg\@
    /* u < 0 → u += mod */
    adds    x4,  x4,  x12
    adcs    x5,  x5,  x13
    adcs    x6,  x6,  x14
    adcs    x7,  x7,  x15
    adc     x8,  x8,  xzr
    b       .Lnorm_loop\@
.Lnot_neg\@:
    /* u ≥ mod ?（无符号 320 位比较） */
    cbnz    x8, .Ldo_sub\@
    cmp     x7,  x15
    b.hi    .Ldo_sub\@
    b.lo    .Lnorm_done\@
    cmp     x6,  x14
    b.hi    .Ldo_sub\@
    b.lo    .Lnorm_done\@
    cmp     x5,  x13
    b.hi    .Ldo_sub\@
    b.lo    .Lnorm_done\@
    cmp     x4,  x12
    b.hs    .Ldo_sub\@
    b       .Lnorm_done\@
.Ldo_sub\@:
    subs    x4,  x4,  x12
    sbcs    x5,  x5,  x13
    sbcs    x6,  x6,  x14
    sbcs    x7,  x7,  x15
    sbc     x8,  x8,  xzr
    b       .Lnorm_loop\@
.Lnorm_done\@:
    stp     x4,  x5,  [x0]
    stp     x6,  x7,  [x0, #16]
.endm

/* ---- MUL512：4×64 位学校书乘，z[0..7] → x12..x19，行进位链，c → x20 ----
 * 约定：a[0..3] 在 x4..x7，b[0..3] 在 x8..x11；破坏 x12..x24。
 * 平方复用此宏（a×a，无需倍乘逻辑）。 */
.macro MUL512
    /* ---- mul512：行进位链（t0..t7=x12..x19，c=x20） */
    mul     x21, x4, x8
    umulh   x22, x4, x8
    mov     x12, x21
    mov     x20, x22
    mul     x21, x4, x9
    umulh   x22, x4, x9
    adds    x13, x21, x20
    adc     x20, x22, xzr
    mul     x21, x4, x10
    umulh   x22, x4, x10
    adds    x14, x21, x20
    adc     x20, x22, xzr
    mul     x21, x4, x11
    umulh   x22, x4, x11
    adds    x15, x21, x20
    adc     x20, x22, xzr
    mov     x16, x20
    mul     x21, x5, x8
    umulh   x22, x5, x8
    adds    x13, x21, x13
    adc     x20, x22, xzr
    mul     x21, x5, x9
    umulh   x22, x5, x9
    adds    x23, x14, x20
    adc     x24, xzr, xzr
    adds    x14, x21, x23
    adc     x20, x22, x24
    mul     x21, x5, x10
    umulh   x22, x5, x10
    adds    x23, x15, x20
    adc     x24, xzr, xzr
    adds    x15, x21, x23
    adc     x20, x22, x24
    mul     x21, x5, x11
    umulh   x22, x5, x11
    adds    x23, x16, x20
    adc     x24, xzr, xzr
    adds    x16, x21, x23
    adc     x20, x22, x24
    mov     x17, x20
    mul     x21, x6, x8
    umulh   x22, x6, x8
    adds    x14, x21, x14
    adc     x20, x22, xzr
    mul     x21, x6, x9
    umulh   x22, x6, x9
    adds    x23, x15, x20
    adc     x24, xzr, xzr
    adds    x15, x21, x23
    adc     x20, x22, x24
    mul     x21, x6, x10
    umulh   x22, x6, x10
    adds    x23, x16, x20
    adc     x24, xzr, xzr
    adds    x16, x21, x23
    adc     x20, x22, x24
    mul     x21, x6, x11
    umulh   x22, x6, x11
    adds    x23, x17, x20
    adc     x24, xzr, xzr
    adds    x17, x21, x23
    adc     x20, x22, x24
    mov     x18, x20
    mul     x21, x7, x8
    umulh   x22, x7, x8
    adds    x15, x21, x15
    adc     x20, x22, xzr
    mul     x21, x7, x9
    umulh   x22, x7, x9
    adds    x23, x16, x20
    adc     x24, xzr, xzr
    adds    x16, x21, x23
    adc     x20, x22, x24
    mul     x21, x7, x10
    umulh   x22, x7, x10
    adds    x23, x17, x20
    adc     x24, xzr, xzr
    adds    x17, x21, x23
    adc     x20, x22, x24
    mul     x21, x7, x11
    umulh   x22, x7, x11
    adds    x23, x18, x20
    adc     x24, xzr, xzr
    adds    x18, x21, x23
    adc     x20, x22, x24
    mov     x19, x20
.endm

/* ======================================================================
 * fe256_sol_mul_mod_p(r, a, b, mod, is_sm2)
 * ====================================================================== */
.globl CL_ASM_SYM(fe256_sol_mul_mod_p)
#if !defined(__APPLE__)
.type  fe256_sol_mul_mod_p, %function
#endif
.align 4
CL_ASM_SYM(fe256_sol_mul_mod_p):
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    /* b[0..3] → x8..x11：先取 b，x2 释放后暂存 is_sm2
     * （is_sm2 由 w4 传入，而 x4 马上要装 a[0]，必须先挪走） */
    ldp     x8,  x9,  [x2]
    ldp     x10, x11, [x2, #16]
    mov     w2,  w4
    /* a[0..3] → x4..x7 */
    ldp     x4,  x5,  [x1]
    ldp     x6,  x7,  [x1, #16]

    MUL512
    /* ---- reduce（z 在 x12..x19；x3=mod、w2=is_sm2 已就位） ---- */
    REDUCE

    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ret
#if !defined(__APPLE__)
.size fe256_sol_mul_mod_p, .-fe256_sol_mul_mod_p
#endif

/* ======================================================================
 * fe256_sol_sqr_mod_p(r, a, mod, is_sm2)
 * ====================================================================== */
.globl CL_ASM_SYM(fe256_sol_sqr_mod_p)
#if !defined(__APPLE__)
.type  fe256_sol_sqr_mod_p, %function
#endif
.align 4
CL_ASM_SYM(fe256_sol_sqr_mod_p):
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    /* 参数 (r, a, mod, is_sm2) → REDUCE 约定 (x0=r, w2=is_sm2, x3=mod)。
     * 先用 x8 暂存 mod：w2/x2、w3/x3 各自同寄存器，直接 mov 会互相抹掉。 */
    mov     x8,  x2
    mov     w2,  w3
    mov     x3,  x8

    /* a[0..3] → x4..x7，同时 a 也作为 b → x8..x11（平方 = a×a） */
    ldp     x4,  x5,  [x1]
    ldp     x6,  x7,  [x1, #16]
    ldp     x8,  x9,  [x1]
    ldp     x10, x11, [x1, #16]

    MUL512

    /* ---- reduce ---- */
    REDUCE

    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ret
#if !defined(__APPLE__)
.size fe256_sol_sqr_mod_p, .-fe256_sol_sqr_mod_p
#endif

#endif /* __GNUC__ || __clang__ */
#endif /* __aarch64__ */
