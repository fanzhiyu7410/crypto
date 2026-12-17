/*
 * cryptolib SHA-256 ARMv8 Crypto Extension（自研调度）。
 * void cl_sha256_arm_blocks(uint32_t state[8], const uint8_t *data, size_t nblocks);
 *
 * 寄存器：x0=state, x1=data, x2=nblocks
 * v0/v1 = ABEF/CDGH；v4..v7 = MSG；v16/v17 = WK 交替；v2 = h 前 STATE0 备份
 * 每 4 轮：ld1 K → add WK → su0 → mov → sha256h → sha256h2 → su1
 */
#if defined(__aarch64__)
#if defined(__GNUC__) || defined(__clang__)

.text
.arch armv8-a+crypto
.align 4

#if defined(__APPLE__)
#define CL_ASM_SYM(name) _##name
#else
#define CL_ASM_SYM(name) name
#endif

#if defined(__APPLE__)
.section __TEXT,__const
#else
.section .rodata
#endif
.align 4
.Lsha256_k:
    .long 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5
    .long 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5
    .long 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3
    .long 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174
    .long 0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC
    .long 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA
    .long 0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7
    .long 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967
    .long 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13
    .long 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85
    .long 0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3
    .long 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070
    .long 0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5
    .long 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3
    .long 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208
    .long 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2

.text
.align 4
.globl CL_ASM_SYM(cl_sha256_arm_blocks)
#if !defined(__APPLE__)
.type CL_ASM_SYM(cl_sha256_arm_blocks), %function
#endif
CL_ASM_SYM(cl_sha256_arm_blocks):
    cbz     x2, .Lret
    ld1     { v0.4s, v1.4s }, [x0]

.Lblock:
    /* 保存压缩前状态 */
    mov     v18.16b, v0.16b
    mov     v19.16b, v1.16b

    /* 载入 64B 大端消息并字节反转成字 */
    ld1     { v4.16b, v5.16b, v6.16b, v7.16b }, [x1], #64
    rev32   v4.16b, v4.16b
    rev32   v5.16b, v5.16b
    rev32   v6.16b, v6.16b
    rev32   v7.16b, v7.16b

#if defined(__APPLE__)
    adrp    x3, .Lsha256_k@PAGE
    add     x3, x3, .Lsha256_k@PAGEOFF
#else
    adrp    x3, .Lsha256_k
    add     x3, x3, :lo12:.Lsha256_k
#endif

    /* ---- rounds 0..15 ---- */
    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v4.4s
    sha256su0 v4.4s, v5.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s
    sha256su1 v4.4s, v6.4s, v7.4s

    ld1     { v17.4s }, [x3], #16
    add     v17.4s, v17.4s, v5.4s
    sha256su0 v5.4s, v6.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s
    sha256su1 v5.4s, v7.4s, v4.4s

    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v6.4s
    sha256su0 v6.4s, v7.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s
    sha256su1 v6.4s, v4.4s, v5.4s

    ld1     { v17.4s }, [x3], #16
    add     v17.4s, v17.4s, v7.4s
    sha256su0 v7.4s, v4.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s
    sha256su1 v7.4s, v5.4s, v6.4s

    /* ---- rounds 16..31 ---- */
    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v4.4s
    sha256su0 v4.4s, v5.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s
    sha256su1 v4.4s, v6.4s, v7.4s

    ld1     { v17.4s }, [x3], #16
    add     v17.4s, v17.4s, v5.4s
    sha256su0 v5.4s, v6.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s
    sha256su1 v5.4s, v7.4s, v4.4s

    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v6.4s
    sha256su0 v6.4s, v7.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s
    sha256su1 v6.4s, v4.4s, v5.4s

    ld1     { v17.4s }, [x3], #16
    add     v17.4s, v17.4s, v7.4s
    sha256su0 v7.4s, v4.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s
    sha256su1 v7.4s, v5.4s, v6.4s

    /* ---- rounds 32..47 ---- */
    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v4.4s
    sha256su0 v4.4s, v5.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s
    sha256su1 v4.4s, v6.4s, v7.4s

    ld1     { v17.4s }, [x3], #16
    add     v17.4s, v17.4s, v5.4s
    sha256su0 v5.4s, v6.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s
    sha256su1 v5.4s, v7.4s, v4.4s

    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v6.4s
    sha256su0 v6.4s, v7.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s
    sha256su1 v6.4s, v4.4s, v5.4s

    ld1     { v17.4s }, [x3], #16
    add     v17.4s, v17.4s, v7.4s
    sha256su0 v7.4s, v4.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s
    /* v7 su1 延后到 round 48 后 */

    /* ---- rounds 48..63 ---- */
    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v4.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s
    sha256su1 v7.4s, v5.4s, v6.4s

    ld1     { v17.4s }, [x3], #16
    add     v17.4s, v17.4s, v5.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s

    ld1     { v16.4s }, [x3], #16
    add     v16.4s, v16.4s, v6.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v16.4s
    sha256h2 q1, q2, v16.4s

    ld1     { v17.4s }, [x3]
    add     v17.4s, v17.4s, v7.4s
    mov     v2.16b, v0.16b
    sha256h q0, q1, v17.4s
    sha256h2 q1, q2, v17.4s

    add     v0.4s, v0.4s, v18.4s
    add     v1.4s, v1.4s, v19.4s

    subs    x2, x2, #1
    b.ne    .Lblock

    st1     { v0.4s, v1.4s }, [x0]
.Lret:
    ret

#if !defined(__APPLE__)
.size CL_ASM_SYM(cl_sha256_arm_blocks), .-CL_ASM_SYM(cl_sha256_arm_blocks)
#endif

#endif /* GNUC/clang */
#endif /* aarch64 */
