/* aarch64 AES-128 CBC encrypt：OpenSSL aesv8 链式首轮合并 + 轮间重叠 load/store */
#if defined(__aarch64__)
#if defined(__GNUC__) || defined(__clang__)
.text
#if defined(__APPLE__)
.arch armv8.2-a+crypto
#define CL_ASM_SYM(name) _##name
#else
.arch armv8-a+crypto
#define CL_ASM_SYM(name) name
#endif

.align 4
.globl CL_ASM_SYM(cl_aes_arm_cbc_encrypt128)
#if !defined(__APPLE__)
.type cl_aes_arm_cbc_encrypt128, %function
#endif
/*
 * void cl_aes_arm_cbc_encrypt128(const uint8_t *rk, uint8_t iv[16],
 *     const uint8_t *in, uint8_t *out, size_t nblocks);
 * x0=rk x1=iv x2=in x3=out x4=nblocks
 *
 * v0  = ivec/密文
 * v1  = 状态
 * v16 = rk0（首轮）/ 下一块明文^(rk0^rkl)（循环）
 * v17 = rk1
 * v25 = rk2  v26 = rk3
 * v18..v23 = rk4..rk9
 * v24 = rk10
 * v27 = rk0^rk10
 */
CL_ASM_SYM(cl_aes_arm_cbc_encrypt128):
    cbz     x4, .Lret
    lsl     x4, x4, #4                  /* byte length */
    mov     x8, #16
    subs    x4, x4, #16
    csel    x8, xzr, x8, eq             /* 1 块：step=0 */

    ld1     {v0.16b}, [x1]              /* IV */
    ld1     {v1.16b}, [x2], x8          /* 首块明文 */

    ld1     {v16.16b, v17.16b}, [x0]    /* rk0, rk1 */
    ldp     q25, q26, [x0, #32]         /* rk2, rk3 */
    ldp     q18, q19, [x0, #64]         /* rk4, rk5 */
    ldp     q20, q21, [x0, #96]         /* rk6, rk7 */
    ldp     q22, q23, [x0, #128]        /* rk8, rk9 */
    ldr     q24, [x0, #160]             /* rk10 */

    eor     v1.16b, v1.16b, v0.16b      /* P ^ IV */
    eor     v27.16b, v16.16b, v24.16b   /* rk0 ^ last */

    aese    v1.16b, v16.16b
    aesmc   v1.16b, v1.16b
    b       .Lenter

.align 4
.Loop:
    aese    v1.16b, v16.16b             /* 下一块首轮（v16=P'^(rk0^last)） */
    aesmc   v1.16b, v1.16b
    st1     {v0.16b}, [x3], #16
.Lenter:
    aese    v1.16b, v17.16b
    aesmc   v1.16b, v1.16b
    subs    x4, x4, #16
    aese    v1.16b, v25.16b
    aesmc   v1.16b, v1.16b
    mov     x8, #16
    csel    x8, xzr, x8, eq             /* 最后一块：不再前进 in */
    aese    v1.16b, v26.16b
    aesmc   v1.16b, v1.16b
    aese    v1.16b, v18.16b
    aesmc   v1.16b, v1.16b
    aese    v1.16b, v19.16b
    aesmc   v1.16b, v1.16b
    ld1     {v16.16b}, [x2], x8
    aese    v1.16b, v20.16b
    aesmc   v1.16b, v1.16b
    aese    v1.16b, v21.16b
    aesmc   v1.16b, v1.16b
    aese    v1.16b, v22.16b
    aesmc   v1.16b, v1.16b
    eor     v16.16b, v16.16b, v27.16b
    aese    v1.16b, v23.16b
    eor     v0.16b, v1.16b, v24.16b
    b.hs    .Loop

    st1     {v0.16b}, [x3]
    st1     {v0.16b}, [x1]
.Lret:
    ret
#if !defined(__APPLE__)
.size cl_aes_arm_cbc_encrypt128, .-cl_aes_arm_cbc_encrypt128
#endif
#endif
#endif

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
