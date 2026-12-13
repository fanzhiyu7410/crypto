/*
 * cryptolib SHA-512 AArch64 soft asm (self-authored).
 * 环形 w[16]；无 SHA512 ISA 的 SoC 走此路径。
 * void cl_sha512_blocks_arm(uint64_t state[8], const uint8_t *data, size_t nblocks);
 */
#if defined(__aarch64__)
#if defined(__GNUC__) || defined(__clang__)

.text
.arch armv8-a

.section .rodata
.align 3
.Lsha512_k:
    .quad 0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC
    .quad 0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118
    .quad 0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2
    .quad 0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694
    .quad 0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65
    .quad 0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5
    .quad 0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4
    .quad 0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70
    .quad 0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF
    .quad 0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B
    .quad 0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30
    .quad 0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8
    .quad 0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8
    .quad 0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3
    .quad 0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC
    .quad 0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B
    .quad 0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178
    .quad 0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B
    .quad 0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C
    .quad 0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817

.text
.align 4
.globl cl_sha512_blocks_arm
.type cl_sha512_blocks_arm, %function
cl_sha512_blocks_arm:
    cbz     x2, .Lsha512_ret
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-16]!
    stp     x21, x22, [sp, #-16]!
    stp     x23, x24, [sp, #-16]!
    stp     x25, x26, [sp, #-16]!
    stp     x27, x28, [sp, #-16]!
    sub     sp, sp, #192
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    adrp    x23, .Lsha512_k
    add     x23, x23, :lo12:.Lsha512_k

.Lsha512_block:
    ldr     x3, [x20, #0]
    rev     x3, x3
    str     x3, [sp, #0]
    ldr     x3, [x20, #8]
    rev     x3, x3
    str     x3, [sp, #8]
    ldr     x3, [x20, #16]
    rev     x3, x3
    str     x3, [sp, #16]
    ldr     x3, [x20, #24]
    rev     x3, x3
    str     x3, [sp, #24]
    ldr     x3, [x20, #32]
    rev     x3, x3
    str     x3, [sp, #32]
    ldr     x3, [x20, #40]
    rev     x3, x3
    str     x3, [sp, #40]
    ldr     x3, [x20, #48]
    rev     x3, x3
    str     x3, [sp, #48]
    ldr     x3, [x20, #56]
    rev     x3, x3
    str     x3, [sp, #56]
    ldr     x3, [x20, #64]
    rev     x3, x3
    str     x3, [sp, #64]
    ldr     x3, [x20, #72]
    rev     x3, x3
    str     x3, [sp, #72]
    ldr     x3, [x20, #80]
    rev     x3, x3
    str     x3, [sp, #80]
    ldr     x3, [x20, #88]
    rev     x3, x3
    str     x3, [sp, #88]
    ldr     x3, [x20, #96]
    rev     x3, x3
    str     x3, [sp, #96]
    ldr     x3, [x20, #104]
    rev     x3, x3
    str     x3, [sp, #104]
    ldr     x3, [x20, #112]
    rev     x3, x3
    str     x3, [sp, #112]
    ldr     x3, [x20, #120]
    rev     x3, x3
    str     x3, [sp, #120]
    ldp     x10, x11, [x19]
    ldp     x12, x13, [x19, #16]
    ldp     x14, x15, [x19, #32]
    ldp     x16, x17, [x19, #48]
    stp     x10, x11, [sp, #128]
    stp     x12, x13, [sp, #144]
    stp     x14, x15, [sp, #160]
    stp     x16, x17, [sp, #176]

    ldr     x4, [sp, #0]
    /* round 0 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #0]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    ldr     x4, [sp, #8]
    /* round 1 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #8]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    ldr     x4, [sp, #16]
    /* round 2 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #16]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    ldr     x4, [sp, #24]
    /* round 3 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #24]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    ldr     x4, [sp, #32]
    /* round 4 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #32]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    ldr     x4, [sp, #40]
    /* round 5 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #40]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    ldr     x4, [sp, #48]
    /* round 6 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #48]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    ldr     x4, [sp, #56]
    /* round 7 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #56]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    ldr     x4, [sp, #64]
    /* round 8 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #64]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    ldr     x4, [sp, #72]
    /* round 9 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #72]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    ldr     x4, [sp, #80]
    /* round 10 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #80]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    ldr     x4, [sp, #88]
    /* round 11 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #88]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    ldr     x4, [sp, #96]
    /* round 12 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #96]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    ldr     x4, [sp, #104]
    /* round 13 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #104]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    ldr     x4, [sp, #112]
    /* round 14 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #112]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    ldr     x4, [sp, #120]
    /* round 15 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #120]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[16] */
    ldr     x3, [sp, #112]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #8]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #72]
    ldr     x5, [sp, #0]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #0]
    /* round 16 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #128]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[17] */
    ldr     x3, [sp, #120]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #16]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #80]
    ldr     x5, [sp, #8]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #8]
    /* round 17 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #136]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[18] */
    ldr     x3, [sp, #0]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #24]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #88]
    ldr     x5, [sp, #16]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #16]
    /* round 18 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #144]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[19] */
    ldr     x3, [sp, #8]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #32]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #96]
    ldr     x5, [sp, #24]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #24]
    /* round 19 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #152]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[20] */
    ldr     x3, [sp, #16]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #40]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #104]
    ldr     x5, [sp, #32]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #32]
    /* round 20 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #160]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[21] */
    ldr     x3, [sp, #24]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #48]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #112]
    ldr     x5, [sp, #40]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #40]
    /* round 21 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #168]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[22] */
    ldr     x3, [sp, #32]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #56]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #120]
    ldr     x5, [sp, #48]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #48]
    /* round 22 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #176]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[23] */
    ldr     x3, [sp, #40]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #64]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #0]
    ldr     x5, [sp, #56]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #56]
    /* round 23 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #184]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[24] */
    ldr     x3, [sp, #48]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #72]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #8]
    ldr     x5, [sp, #64]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #64]
    /* round 24 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #192]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[25] */
    ldr     x3, [sp, #56]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #80]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #16]
    ldr     x5, [sp, #72]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #72]
    /* round 25 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #200]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[26] */
    ldr     x3, [sp, #64]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #88]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #24]
    ldr     x5, [sp, #80]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #80]
    /* round 26 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #208]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[27] */
    ldr     x3, [sp, #72]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #96]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #32]
    ldr     x5, [sp, #88]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #88]
    /* round 27 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #216]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[28] */
    ldr     x3, [sp, #80]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #104]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #40]
    ldr     x5, [sp, #96]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #96]
    /* round 28 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #224]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[29] */
    ldr     x3, [sp, #88]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #112]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #48]
    ldr     x5, [sp, #104]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #104]
    /* round 29 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #232]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[30] */
    ldr     x3, [sp, #96]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #120]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #56]
    ldr     x5, [sp, #112]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #112]
    /* round 30 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #240]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[31] */
    ldr     x3, [sp, #104]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #0]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #64]
    ldr     x5, [sp, #120]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #120]
    /* round 31 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #248]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[32] */
    ldr     x3, [sp, #112]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #8]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #72]
    ldr     x5, [sp, #0]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #0]
    /* round 32 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #256]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[33] */
    ldr     x3, [sp, #120]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #16]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #80]
    ldr     x5, [sp, #8]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #8]
    /* round 33 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #264]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[34] */
    ldr     x3, [sp, #0]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #24]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #88]
    ldr     x5, [sp, #16]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #16]
    /* round 34 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #272]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[35] */
    ldr     x3, [sp, #8]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #32]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #96]
    ldr     x5, [sp, #24]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #24]
    /* round 35 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #280]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[36] */
    ldr     x3, [sp, #16]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #40]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #104]
    ldr     x5, [sp, #32]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #32]
    /* round 36 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #288]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[37] */
    ldr     x3, [sp, #24]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #48]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #112]
    ldr     x5, [sp, #40]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #40]
    /* round 37 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #296]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[38] */
    ldr     x3, [sp, #32]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #56]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #120]
    ldr     x5, [sp, #48]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #48]
    /* round 38 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #304]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[39] */
    ldr     x3, [sp, #40]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #64]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #0]
    ldr     x5, [sp, #56]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #56]
    /* round 39 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #312]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[40] */
    ldr     x3, [sp, #48]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #72]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #8]
    ldr     x5, [sp, #64]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #64]
    /* round 40 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #320]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[41] */
    ldr     x3, [sp, #56]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #80]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #16]
    ldr     x5, [sp, #72]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #72]
    /* round 41 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #328]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[42] */
    ldr     x3, [sp, #64]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #88]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #24]
    ldr     x5, [sp, #80]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #80]
    /* round 42 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #336]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[43] */
    ldr     x3, [sp, #72]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #96]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #32]
    ldr     x5, [sp, #88]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #88]
    /* round 43 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #344]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[44] */
    ldr     x3, [sp, #80]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #104]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #40]
    ldr     x5, [sp, #96]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #96]
    /* round 44 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #352]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[45] */
    ldr     x3, [sp, #88]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #112]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #48]
    ldr     x5, [sp, #104]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #104]
    /* round 45 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #360]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[46] */
    ldr     x3, [sp, #96]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #120]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #56]
    ldr     x5, [sp, #112]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #112]
    /* round 46 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #368]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[47] */
    ldr     x3, [sp, #104]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #0]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #64]
    ldr     x5, [sp, #120]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #120]
    /* round 47 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #376]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[48] */
    ldr     x3, [sp, #112]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #8]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #72]
    ldr     x5, [sp, #0]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #0]
    /* round 48 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #384]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[49] */
    ldr     x3, [sp, #120]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #16]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #80]
    ldr     x5, [sp, #8]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #8]
    /* round 49 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #392]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[50] */
    ldr     x3, [sp, #0]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #24]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #88]
    ldr     x5, [sp, #16]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #16]
    /* round 50 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #400]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[51] */
    ldr     x3, [sp, #8]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #32]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #96]
    ldr     x5, [sp, #24]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #24]
    /* round 51 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #408]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[52] */
    ldr     x3, [sp, #16]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #40]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #104]
    ldr     x5, [sp, #32]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #32]
    /* round 52 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #416]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[53] */
    ldr     x3, [sp, #24]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #48]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #112]
    ldr     x5, [sp, #40]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #40]
    /* round 53 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #424]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[54] */
    ldr     x3, [sp, #32]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #56]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #120]
    ldr     x5, [sp, #48]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #48]
    /* round 54 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #432]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[55] */
    ldr     x3, [sp, #40]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #64]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #0]
    ldr     x5, [sp, #56]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #56]
    /* round 55 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #440]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[56] */
    ldr     x3, [sp, #48]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #72]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #8]
    ldr     x5, [sp, #64]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #64]
    /* round 56 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #448]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[57] */
    ldr     x3, [sp, #56]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #80]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #16]
    ldr     x5, [sp, #72]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #72]
    /* round 57 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #456]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[58] */
    ldr     x3, [sp, #64]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #88]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #24]
    ldr     x5, [sp, #80]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #80]
    /* round 58 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #464]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[59] */
    ldr     x3, [sp, #72]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #96]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #32]
    ldr     x5, [sp, #88]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #88]
    /* round 59 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #472]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[60] */
    ldr     x3, [sp, #80]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #104]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #40]
    ldr     x5, [sp, #96]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #96]
    /* round 60 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #480]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[61] */
    ldr     x3, [sp, #88]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #112]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #48]
    ldr     x5, [sp, #104]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #104]
    /* round 61 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #488]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[62] */
    ldr     x3, [sp, #96]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #120]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #56]
    ldr     x5, [sp, #112]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #112]
    /* round 62 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #496]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[63] */
    ldr     x3, [sp, #104]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #0]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #64]
    ldr     x5, [sp, #120]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #120]
    /* round 63 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #504]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[64] */
    ldr     x3, [sp, #112]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #8]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #72]
    ldr     x5, [sp, #0]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #0]
    /* round 64 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #512]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[65] */
    ldr     x3, [sp, #120]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #16]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #80]
    ldr     x5, [sp, #8]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #8]
    /* round 65 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #520]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[66] */
    ldr     x3, [sp, #0]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #24]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #88]
    ldr     x5, [sp, #16]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #16]
    /* round 66 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #528]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[67] */
    ldr     x3, [sp, #8]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #32]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #96]
    ldr     x5, [sp, #24]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #24]
    /* round 67 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #536]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[68] */
    ldr     x3, [sp, #16]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #40]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #104]
    ldr     x5, [sp, #32]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #32]
    /* round 68 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #544]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[69] */
    ldr     x3, [sp, #24]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #48]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #112]
    ldr     x5, [sp, #40]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #40]
    /* round 69 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #552]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[70] */
    ldr     x3, [sp, #32]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #56]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #120]
    ldr     x5, [sp, #48]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #48]
    /* round 70 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #560]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[71] */
    ldr     x3, [sp, #40]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #64]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #0]
    ldr     x5, [sp, #56]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #56]
    /* round 71 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #568]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    /* schedule W[72] */
    ldr     x3, [sp, #48]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #72]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #8]
    ldr     x5, [sp, #64]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #64]
    /* round 72 */
    ror     x3, x14, #14
    eor     x3, x3, x14, ror #18
    eor     x3, x3, x14, ror #41
    bic     x5, x16, x14
    and     x6, x14, x15
    eor     x5, x5, x6
    ldr     x6, [x23, #576]
    add     x3, x3, x17
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x10, #28
    eor     x5, x5, x10, ror #34
    eor     x5, x5, x10, ror #39
    and     x6, x10, x11
    and     x7, x10, x12
    and     x8, x11, x12
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x13, x13, x3
    add     x3, x3, x5
    mov     x17, x3
    /* schedule W[73] */
    ldr     x3, [sp, #56]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #80]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #16]
    ldr     x5, [sp, #72]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #72]
    /* round 73 */
    ror     x3, x13, #14
    eor     x3, x3, x13, ror #18
    eor     x3, x3, x13, ror #41
    bic     x5, x15, x13
    and     x6, x13, x14
    eor     x5, x5, x6
    ldr     x6, [x23, #584]
    add     x3, x3, x16
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x17, #28
    eor     x5, x5, x17, ror #34
    eor     x5, x5, x17, ror #39
    and     x6, x17, x10
    and     x7, x17, x11
    and     x8, x10, x11
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x12, x12, x3
    add     x3, x3, x5
    mov     x16, x3
    /* schedule W[74] */
    ldr     x3, [sp, #64]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #88]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #24]
    ldr     x5, [sp, #80]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #80]
    /* round 74 */
    ror     x3, x12, #14
    eor     x3, x3, x12, ror #18
    eor     x3, x3, x12, ror #41
    bic     x5, x14, x12
    and     x6, x12, x13
    eor     x5, x5, x6
    ldr     x6, [x23, #592]
    add     x3, x3, x15
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x16, #28
    eor     x5, x5, x16, ror #34
    eor     x5, x5, x16, ror #39
    and     x6, x16, x17
    and     x7, x16, x10
    and     x8, x17, x10
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x11, x11, x3
    add     x3, x3, x5
    mov     x15, x3
    /* schedule W[75] */
    ldr     x3, [sp, #72]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #96]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #32]
    ldr     x5, [sp, #88]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #88]
    /* round 75 */
    ror     x3, x11, #14
    eor     x3, x3, x11, ror #18
    eor     x3, x3, x11, ror #41
    bic     x5, x13, x11
    and     x6, x11, x12
    eor     x5, x5, x6
    ldr     x6, [x23, #600]
    add     x3, x3, x14
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x15, #28
    eor     x5, x5, x15, ror #34
    eor     x5, x5, x15, ror #39
    and     x6, x15, x16
    and     x7, x15, x17
    and     x8, x16, x17
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x10, x10, x3
    add     x3, x3, x5
    mov     x14, x3
    /* schedule W[76] */
    ldr     x3, [sp, #80]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #104]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #40]
    ldr     x5, [sp, #96]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #96]
    /* round 76 */
    ror     x3, x10, #14
    eor     x3, x3, x10, ror #18
    eor     x3, x3, x10, ror #41
    bic     x5, x12, x10
    and     x6, x10, x11
    eor     x5, x5, x6
    ldr     x6, [x23, #608]
    add     x3, x3, x13
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x14, #28
    eor     x5, x5, x14, ror #34
    eor     x5, x5, x14, ror #39
    and     x6, x14, x15
    and     x7, x14, x16
    and     x8, x15, x16
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x17, x17, x3
    add     x3, x3, x5
    mov     x13, x3
    /* schedule W[77] */
    ldr     x3, [sp, #88]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #112]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #48]
    ldr     x5, [sp, #104]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #104]
    /* round 77 */
    ror     x3, x17, #14
    eor     x3, x3, x17, ror #18
    eor     x3, x3, x17, ror #41
    bic     x5, x11, x17
    and     x6, x17, x10
    eor     x5, x5, x6
    ldr     x6, [x23, #616]
    add     x3, x3, x12
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x13, #28
    eor     x5, x5, x13, ror #34
    eor     x5, x5, x13, ror #39
    and     x6, x13, x14
    and     x7, x13, x15
    and     x8, x14, x15
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x16, x16, x3
    add     x3, x3, x5
    mov     x12, x3
    /* schedule W[78] */
    ldr     x3, [sp, #96]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #120]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #56]
    ldr     x5, [sp, #112]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #112]
    /* round 78 */
    ror     x3, x16, #14
    eor     x3, x3, x16, ror #18
    eor     x3, x3, x16, ror #41
    bic     x5, x10, x16
    and     x6, x16, x17
    eor     x5, x5, x6
    ldr     x6, [x23, #624]
    add     x3, x3, x11
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x12, #28
    eor     x5, x5, x12, ror #34
    eor     x5, x5, x12, ror #39
    and     x6, x12, x13
    and     x7, x12, x14
    and     x8, x13, x14
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x15, x15, x3
    add     x3, x3, x5
    mov     x11, x3
    /* schedule W[79] */
    ldr     x3, [sp, #104]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6
    ldr     x5, [sp, #0]
    ror     x6, x5, #1
    eor     x6, x6, x5, ror #8
    eor     x6, x6, x5, lsr #7
    ldr     x3, [sp, #64]
    ldr     x5, [sp, #120]
    add     x4, x4, x3
    add     x6, x6, x5
    add     x4, x4, x6
    str     x4, [sp, #120]
    /* round 79 */
    ror     x3, x15, #14
    eor     x3, x3, x15, ror #18
    eor     x3, x3, x15, ror #41
    bic     x5, x17, x15
    and     x6, x15, x16
    eor     x5, x5, x6
    ldr     x6, [x23, #632]
    add     x3, x3, x10
    add     x3, x3, x5
    add     x3, x3, x6
    add     x3, x3, x4
    ror     x5, x11, #28
    eor     x5, x5, x11, ror #34
    eor     x5, x5, x11, ror #39
    and     x6, x11, x12
    and     x7, x11, x13
    and     x8, x12, x13
    eor     x6, x6, x7
    eor     x6, x6, x8
    add     x5, x5, x6
    add     x14, x14, x3
    add     x3, x3, x5
    mov     x10, x3
    ldp     x3, x4, [sp, #128]
    ldp     x5, x6, [sp, #144]
    ldp     x7, x8, [sp, #160]
    ldp     x9, x22, [sp, #176]
    add     x10, x10, x3
    add     x11, x11, x4
    add     x12, x12, x5
    add     x13, x13, x6
    add     x14, x14, x7
    add     x15, x15, x8
    add     x16, x16, x9
    add     x17, x17, x22
    stp     x10, x11, [x19]
    stp     x12, x13, [x19, #16]
    stp     x14, x15, [x19, #32]
    stp     x16, x17, [x19, #48]
    add     x20, x20, #128
    subs    x21, x21, #1
    b.ne    .Lsha512_block

    add     sp, sp, #192
    ldp     x27, x28, [sp], #16
    ldp     x25, x26, [sp], #16
    ldp     x23, x24, [sp], #16
    ldp     x21, x22, [sp], #16
    ldp     x19, x20, [sp], #16
    ldp     x29, x30, [sp], #16
.Lsha512_ret:
    ret
.size cl_sha512_blocks_arm, .-cl_sha512_blocks_arm

#endif
#endif
