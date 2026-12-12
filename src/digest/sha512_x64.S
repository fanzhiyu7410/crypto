/*
 * cryptolib SHA-512 x86-64 block transform (self-authored).
 * BMI2 RORX；Maj 复用；T2 流水；向量四车道 vprorq/vpternlogq。
 */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.section .rodata
.p2align 6
.Lsha512_bswap:
    .byte 7,6,5,4,3,2,1,0, 15,14,13,12,11,10,9,8
    .byte 7,6,5,4,3,2,1,0, 15,14,13,12,11,10,9,8
.p2align 6
.Lsha512_k:
    .quad 0x428A2F98D728AE22
    .quad 0x7137449123EF65CD
    .quad 0xB5C0FBCFEC4D3B2F
    .quad 0xE9B5DBA58189DBBC
    .quad 0x3956C25BF348B538
    .quad 0x59F111F1B605D019
    .quad 0x923F82A4AF194F9B
    .quad 0xAB1C5ED5DA6D8118
    .quad 0xD807AA98A3030242
    .quad 0x12835B0145706FBE
    .quad 0x243185BE4EE4B28C
    .quad 0x550C7DC3D5FFB4E2
    .quad 0x72BE5D74F27B896F
    .quad 0x80DEB1FE3B1696B1
    .quad 0x9BDC06A725C71235
    .quad 0xC19BF174CF692694
    .quad 0xE49B69C19EF14AD2
    .quad 0xEFBE4786384F25E3
    .quad 0x0FC19DC68B8CD5B5
    .quad 0x240CA1CC77AC9C65
    .quad 0x2DE92C6F592B0275
    .quad 0x4A7484AA6EA6E483
    .quad 0x5CB0A9DCBD41FBD4
    .quad 0x76F988DA831153B5
    .quad 0x983E5152EE66DFAB
    .quad 0xA831C66D2DB43210
    .quad 0xB00327C898FB213F
    .quad 0xBF597FC7BEEF0EE4
    .quad 0xC6E00BF33DA88FC2
    .quad 0xD5A79147930AA725
    .quad 0x06CA6351E003826F
    .quad 0x142929670A0E6E70
    .quad 0x27B70A8546D22FFC
    .quad 0x2E1B21385C26C926
    .quad 0x4D2C6DFC5AC42AED
    .quad 0x53380D139D95B3DF
    .quad 0x650A73548BAF63DE
    .quad 0x766A0ABB3C77B2A8
    .quad 0x81C2C92E47EDAEE6
    .quad 0x92722C851482353B
    .quad 0xA2BFE8A14CF10364
    .quad 0xA81A664BBC423001
    .quad 0xC24B8B70D0F89791
    .quad 0xC76C51A30654BE30
    .quad 0xD192E819D6EF5218
    .quad 0xD69906245565A910
    .quad 0xF40E35855771202A
    .quad 0x106AA07032BBD1B8
    .quad 0x19A4C116B8D2D0C8
    .quad 0x1E376C085141AB53
    .quad 0x2748774CDF8EEB99
    .quad 0x34B0BCB5E19B48A8
    .quad 0x391C0CB3C5C95A63
    .quad 0x4ED8AA4AE3418ACB
    .quad 0x5B9CCA4F7763E373
    .quad 0x682E6FF3D6B2B8A3
    .quad 0x748F82EE5DEFB2FC
    .quad 0x78A5636F43172F60
    .quad 0x84C87814A1F0AB72
    .quad 0x8CC702081A6439EC
    .quad 0x90BEFFFA23631E28
    .quad 0xA4506CEBDE82BDE9
    .quad 0xBEF9A3F7B2C67915
    .quad 0xC67178F2E372532B
    .quad 0xCA273ECEEA26619C
    .quad 0xD186B8C721C0C207
    .quad 0xEADA7DD6CDE0EB1E
    .quad 0xF57D4F7FEE6ED178
    .quad 0x06F067AA72176FBA
    .quad 0x0A637DC5A2C898A6
    .quad 0x113F9804BEF90DAE
    .quad 0x1B710B35131C471B
    .quad 0x28DB77F523047D84
    .quad 0x32CAAB7B40C72493
    .quad 0x3C9EBE0A15C9BEBC
    .quad 0x431D67C49C100D4C
    .quad 0x4CC5D4BECB3E42B6
    .quad 0x597F299CFC657E2A
    .quad 0x5FCB6FAB3AD6FAEC
    .quad 0x6C44198C4A475817
.text
.p2align 5
#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_sha512_blocks_asm
.def cl_sha512_blocks_asm; .scl 2; .type 32; .endef
cl_sha512_blocks_asm:
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
#else
.globl cl_sha512_blocks_asm
.type cl_sha512_blocks_asm, @function
cl_sha512_blocks_asm:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    pushq %rsi
    pushq %rdi
#endif
    movq %rsp, %rax
    andq $-64, %rsp
    subq $704, %rsp
    movq %rax, 664(%rsp)
#if defined(_WIN64) || defined(__CYGWIN__)
    movq %rcx, 640(%rsp)
    movq %rdx, 648(%rsp)
    movq %r8, 656(%rsp)
#else
    movq %rdi, 640(%rsp)
    movq %rsi, 648(%rsp)
    movq %rdx, 656(%rsp)
#endif
    cmpq $0, 656(%rsp)
    je .Ldone_cl_sha512_blocks_asm
.Lblk_cl_sha512_blocks_asm:
    movq 648(%rsp), %r8
    movq 0(%r8), %rax
    bswapq %rax
    movq %rax, 0(%rsp)
    movq 8(%r8), %rax
    bswapq %rax
    movq %rax, 8(%rsp)
    movq 16(%r8), %rax
    bswapq %rax
    movq %rax, 16(%rsp)
    movq 24(%r8), %rax
    bswapq %rax
    movq %rax, 24(%rsp)
    movq 32(%r8), %rax
    bswapq %rax
    movq %rax, 32(%rsp)
    movq 40(%r8), %rax
    bswapq %rax
    movq %rax, 40(%rsp)
    movq 48(%r8), %rax
    bswapq %rax
    movq %rax, 48(%rsp)
    movq 56(%r8), %rax
    bswapq %rax
    movq %rax, 56(%rsp)
    movq 64(%r8), %rax
    bswapq %rax
    movq %rax, 64(%rsp)
    movq 72(%r8), %rax
    bswapq %rax
    movq %rax, 72(%rsp)
    movq 80(%r8), %rax
    bswapq %rax
    movq %rax, 80(%rsp)
    movq 88(%r8), %rax
    bswapq %rax
    movq %rax, 88(%rsp)
    movq 96(%r8), %rax
    bswapq %rax
    movq %rax, 96(%rsp)
    movq 104(%r8), %rax
    bswapq %rax
    movq %rax, 104(%rsp)
    movq 112(%r8), %rax
    bswapq %rax
    movq %rax, 112(%rsp)
    movq 120(%r8), %rax
    bswapq %rax
    movq %rax, 120(%rsp)
    movq 640(%rsp), %r8
    movq 0(%r8), %r12
    movq 8(%r8), %r13
    movq 16(%r8), %r14
    movq 24(%r8), %r15
    movq 32(%r8), %rbx
    movq 40(%r8), %rbp
    movq 48(%r8), %rsi
    movq 56(%r8), %rdi
    movq %r13, %r8
    xorq %r14, %r8
    xorq %r10, %r10
    /* W[16] */
    movq 8(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 112(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 0(%rsp), %rax
    addq 72(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 128(%rsp)
    /* round 0 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 0(%rsp), %r11
    addq .Lsha512_k + 0(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[17] */
    movq 16(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 120(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 8(%rsp), %rax
    addq 80(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 136(%rsp)
    /* round 1 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 8(%rsp), %r11
    addq .Lsha512_k + 8(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[18] */
    movq 24(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 128(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 16(%rsp), %rax
    addq 88(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 144(%rsp)
    /* round 2 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 16(%rsp), %r11
    addq .Lsha512_k + 16(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[19] */
    movq 32(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 136(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 24(%rsp), %rax
    addq 96(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 152(%rsp)
    /* round 3 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 24(%rsp), %r11
    addq .Lsha512_k + 24(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[20] */
    movq 40(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 144(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 32(%rsp), %rax
    addq 104(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 160(%rsp)
    /* round 4 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 32(%rsp), %r11
    addq .Lsha512_k + 32(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[21] */
    movq 48(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 152(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 40(%rsp), %rax
    addq 112(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 168(%rsp)
    /* round 5 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 40(%rsp), %r11
    addq .Lsha512_k + 40(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[22] */
    movq 56(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 160(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 48(%rsp), %rax
    addq 120(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 176(%rsp)
    /* round 6 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 48(%rsp), %r11
    addq .Lsha512_k + 48(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[23] */
    movq 64(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 168(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 56(%rsp), %rax
    addq 128(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 184(%rsp)
    /* round 7 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 56(%rsp), %r11
    addq .Lsha512_k + 56(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[24] */
    movq 72(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 176(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 64(%rsp), %rax
    addq 136(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 192(%rsp)
    /* round 8 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 64(%rsp), %r11
    addq .Lsha512_k + 64(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[25] */
    movq 80(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 184(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 72(%rsp), %rax
    addq 144(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 200(%rsp)
    /* round 9 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 72(%rsp), %r11
    addq .Lsha512_k + 72(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[26] */
    movq 88(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 192(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 80(%rsp), %rax
    addq 152(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 208(%rsp)
    /* round 10 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 80(%rsp), %r11
    addq .Lsha512_k + 80(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[27] */
    movq 96(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 200(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 88(%rsp), %rax
    addq 160(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 216(%rsp)
    /* round 11 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 88(%rsp), %r11
    addq .Lsha512_k + 88(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[28] */
    movq 104(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 208(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 96(%rsp), %rax
    addq 168(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 224(%rsp)
    /* round 12 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 96(%rsp), %r11
    addq .Lsha512_k + 96(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[29] */
    movq 112(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 216(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 104(%rsp), %rax
    addq 176(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 232(%rsp)
    /* round 13 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 104(%rsp), %r11
    addq .Lsha512_k + 104(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[30] */
    movq 120(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 224(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 112(%rsp), %rax
    addq 184(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 240(%rsp)
    /* round 14 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 112(%rsp), %r11
    addq .Lsha512_k + 112(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[31] */
    movq 128(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 232(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 120(%rsp), %rax
    addq 192(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 248(%rsp)
    /* round 15 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 120(%rsp), %r11
    addq .Lsha512_k + 120(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[32] */
    movq 136(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 240(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 128(%rsp), %rax
    addq 200(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 256(%rsp)
    /* round 16 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 128(%rsp), %r11
    addq .Lsha512_k + 128(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[33] */
    movq 144(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 248(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 136(%rsp), %rax
    addq 208(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 264(%rsp)
    /* round 17 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 136(%rsp), %r11
    addq .Lsha512_k + 136(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[34] */
    movq 152(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 256(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 144(%rsp), %rax
    addq 216(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 272(%rsp)
    /* round 18 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 144(%rsp), %r11
    addq .Lsha512_k + 144(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[35] */
    movq 160(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 264(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 152(%rsp), %rax
    addq 224(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 280(%rsp)
    /* round 19 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 152(%rsp), %r11
    addq .Lsha512_k + 152(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[36] */
    movq 168(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 272(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 160(%rsp), %rax
    addq 232(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 288(%rsp)
    /* round 20 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 160(%rsp), %r11
    addq .Lsha512_k + 160(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[37] */
    movq 176(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 280(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 168(%rsp), %rax
    addq 240(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 296(%rsp)
    /* round 21 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 168(%rsp), %r11
    addq .Lsha512_k + 168(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[38] */
    movq 184(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 288(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 176(%rsp), %rax
    addq 248(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 304(%rsp)
    /* round 22 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 176(%rsp), %r11
    addq .Lsha512_k + 176(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[39] */
    movq 192(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 296(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 184(%rsp), %rax
    addq 256(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 312(%rsp)
    /* round 23 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 184(%rsp), %r11
    addq .Lsha512_k + 184(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[40] */
    movq 200(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 304(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 192(%rsp), %rax
    addq 264(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 320(%rsp)
    /* round 24 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 192(%rsp), %r11
    addq .Lsha512_k + 192(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[41] */
    movq 208(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 312(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 200(%rsp), %rax
    addq 272(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 328(%rsp)
    /* round 25 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 200(%rsp), %r11
    addq .Lsha512_k + 200(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[42] */
    movq 216(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 320(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 208(%rsp), %rax
    addq 280(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 336(%rsp)
    /* round 26 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 208(%rsp), %r11
    addq .Lsha512_k + 208(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[43] */
    movq 224(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 328(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 216(%rsp), %rax
    addq 288(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 344(%rsp)
    /* round 27 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 216(%rsp), %r11
    addq .Lsha512_k + 216(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[44] */
    movq 232(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 336(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 224(%rsp), %rax
    addq 296(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 352(%rsp)
    /* round 28 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 224(%rsp), %r11
    addq .Lsha512_k + 224(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[45] */
    movq 240(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 344(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 232(%rsp), %rax
    addq 304(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 360(%rsp)
    /* round 29 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 232(%rsp), %r11
    addq .Lsha512_k + 232(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[46] */
    movq 248(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 352(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 240(%rsp), %rax
    addq 312(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 368(%rsp)
    /* round 30 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 240(%rsp), %r11
    addq .Lsha512_k + 240(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[47] */
    movq 256(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 360(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 248(%rsp), %rax
    addq 320(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 376(%rsp)
    /* round 31 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 248(%rsp), %r11
    addq .Lsha512_k + 248(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[48] */
    movq 264(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 368(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 256(%rsp), %rax
    addq 328(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 384(%rsp)
    /* round 32 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 256(%rsp), %r11
    addq .Lsha512_k + 256(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[49] */
    movq 272(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 376(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 264(%rsp), %rax
    addq 336(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 392(%rsp)
    /* round 33 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 264(%rsp), %r11
    addq .Lsha512_k + 264(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[50] */
    movq 280(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 384(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 272(%rsp), %rax
    addq 344(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 400(%rsp)
    /* round 34 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 272(%rsp), %r11
    addq .Lsha512_k + 272(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[51] */
    movq 288(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 392(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 280(%rsp), %rax
    addq 352(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 408(%rsp)
    /* round 35 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 280(%rsp), %r11
    addq .Lsha512_k + 280(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[52] */
    movq 296(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 400(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 288(%rsp), %rax
    addq 360(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 416(%rsp)
    /* round 36 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 288(%rsp), %r11
    addq .Lsha512_k + 288(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[53] */
    movq 304(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 408(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 296(%rsp), %rax
    addq 368(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 424(%rsp)
    /* round 37 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 296(%rsp), %r11
    addq .Lsha512_k + 296(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[54] */
    movq 312(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 416(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 304(%rsp), %rax
    addq 376(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 432(%rsp)
    /* round 38 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 304(%rsp), %r11
    addq .Lsha512_k + 304(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[55] */
    movq 320(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 424(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 312(%rsp), %rax
    addq 384(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 440(%rsp)
    /* round 39 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 312(%rsp), %r11
    addq .Lsha512_k + 312(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[56] */
    movq 328(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 432(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 320(%rsp), %rax
    addq 392(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 448(%rsp)
    /* round 40 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 320(%rsp), %r11
    addq .Lsha512_k + 320(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[57] */
    movq 336(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 440(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 328(%rsp), %rax
    addq 400(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 456(%rsp)
    /* round 41 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 328(%rsp), %r11
    addq .Lsha512_k + 328(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[58] */
    movq 344(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 448(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 336(%rsp), %rax
    addq 408(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 464(%rsp)
    /* round 42 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 336(%rsp), %r11
    addq .Lsha512_k + 336(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[59] */
    movq 352(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 456(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 344(%rsp), %rax
    addq 416(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 472(%rsp)
    /* round 43 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 344(%rsp), %r11
    addq .Lsha512_k + 344(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[60] */
    movq 360(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 464(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 352(%rsp), %rax
    addq 424(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 480(%rsp)
    /* round 44 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 352(%rsp), %r11
    addq .Lsha512_k + 352(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[61] */
    movq 368(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 472(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 360(%rsp), %rax
    addq 432(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 488(%rsp)
    /* round 45 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 360(%rsp), %r11
    addq .Lsha512_k + 360(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[62] */
    movq 376(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 480(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 368(%rsp), %rax
    addq 440(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 496(%rsp)
    /* round 46 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 368(%rsp), %r11
    addq .Lsha512_k + 368(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[63] */
    movq 384(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 488(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 376(%rsp), %rax
    addq 448(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 504(%rsp)
    /* round 47 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 376(%rsp), %r11
    addq .Lsha512_k + 376(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[64] */
    movq 392(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 496(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 384(%rsp), %rax
    addq 456(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 512(%rsp)
    /* round 48 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 384(%rsp), %r11
    addq .Lsha512_k + 384(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[65] */
    movq 400(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 504(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 392(%rsp), %rax
    addq 464(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 520(%rsp)
    /* round 49 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 392(%rsp), %r11
    addq .Lsha512_k + 392(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[66] */
    movq 408(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 512(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 400(%rsp), %rax
    addq 472(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 528(%rsp)
    /* round 50 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 400(%rsp), %r11
    addq .Lsha512_k + 400(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[67] */
    movq 416(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 520(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 408(%rsp), %rax
    addq 480(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 536(%rsp)
    /* round 51 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 408(%rsp), %r11
    addq .Lsha512_k + 408(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[68] */
    movq 424(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 528(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 416(%rsp), %rax
    addq 488(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 544(%rsp)
    /* round 52 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 416(%rsp), %r11
    addq .Lsha512_k + 416(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[69] */
    movq 432(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 536(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 424(%rsp), %rax
    addq 496(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 552(%rsp)
    /* round 53 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 424(%rsp), %r11
    addq .Lsha512_k + 424(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[70] */
    movq 440(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 544(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 432(%rsp), %rax
    addq 504(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 560(%rsp)
    /* round 54 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 432(%rsp), %r11
    addq .Lsha512_k + 432(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[71] */
    movq 448(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 552(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 440(%rsp), %rax
    addq 512(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 568(%rsp)
    /* round 55 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 440(%rsp), %r11
    addq .Lsha512_k + 440(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[72] */
    movq 456(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 560(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 448(%rsp), %rax
    addq 520(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 576(%rsp)
    /* round 56 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 448(%rsp), %r11
    addq .Lsha512_k + 448(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* W[73] */
    movq 464(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 568(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 456(%rsp), %rax
    addq 528(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 584(%rsp)
    /* round 57 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 456(%rsp), %r11
    addq .Lsha512_k + 456(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* W[74] */
    movq 472(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 576(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 464(%rsp), %rax
    addq 536(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 592(%rsp)
    /* round 58 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 464(%rsp), %r11
    addq .Lsha512_k + 464(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* W[75] */
    movq 480(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 584(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 472(%rsp), %rax
    addq 544(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 600(%rsp)
    /* round 59 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 472(%rsp), %r11
    addq .Lsha512_k + 472(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[76] */
    movq 488(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 592(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 480(%rsp), %rax
    addq 552(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 608(%rsp)
    /* round 60 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 480(%rsp), %r11
    addq .Lsha512_k + 480(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* W[77] */
    movq 496(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 600(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 488(%rsp), %rax
    addq 560(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 616(%rsp)
    /* round 61 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 488(%rsp), %r11
    addq .Lsha512_k + 488(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* W[78] */
    movq 504(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 608(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 496(%rsp), %rax
    addq 568(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 624(%rsp)
    /* round 62 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 496(%rsp), %r11
    addq .Lsha512_k + 496(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* W[79] */
    movq 512(%rsp), %rax
    rorxq $1, %rax, %rcx
    rorxq $8, %rax, %rdx
    shrq $7, %rax
    xorq %rcx, %rdx
    xorq %rdx, %rax
    movq 616(%rsp), %rcx
    rorxq $19, %rcx, %rdx
    rorxq $61, %rcx, %r9
    shrq $6, %rcx
    xorq %rdx, %r9
    xorq %r9, %rcx
    addq 504(%rsp), %rax
    addq 576(%rsp), %rax
    addq %rcx, %rax
    movq %rax, 632(%rsp)
    /* round 63 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 504(%rsp), %r11
    addq .Lsha512_k + 504(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* round 64 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 512(%rsp), %r11
    addq .Lsha512_k + 512(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 65 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 520(%rsp), %r11
    addq .Lsha512_k + 520(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 66 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 528(%rsp), %r11
    addq .Lsha512_k + 528(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 67 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 536(%rsp), %r11
    addq .Lsha512_k + 536(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* round 68 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 544(%rsp), %r11
    addq .Lsha512_k + 544(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 69 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 552(%rsp), %r11
    addq .Lsha512_k + 552(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 70 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 560(%rsp), %r11
    addq .Lsha512_k + 560(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 71 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 568(%rsp), %r11
    addq .Lsha512_k + 568(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* round 72 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    movq 576(%rsp), %r11
    addq .Lsha512_k + 576(%rip), %r11
    addq %r11, %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 73 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    movq 584(%rsp), %r11
    addq .Lsha512_k + 584(%rip), %r11
    addq %r11, %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 74 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    movq 592(%rsp), %r11
    addq .Lsha512_k + 592(%rip), %r11
    addq %r11, %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 75 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    movq 600(%rsp), %r11
    addq .Lsha512_k + 600(%rip), %r11
    addq %r11, %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* round 76 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    movq 608(%rsp), %r11
    addq .Lsha512_k + 608(%rip), %r11
    addq %r11, %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 77 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    movq 616(%rsp), %r11
    addq .Lsha512_k + 616(%rip), %r11
    addq %r11, %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 78 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    movq 624(%rsp), %r11
    addq .Lsha512_k + 624(%rip), %r11
    addq %r11, %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 79 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    movq 632(%rsp), %r11
    addq .Lsha512_k + 632(%rip), %r11
    addq %r11, %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    addq %r10, %r12
    movq 640(%rsp), %r8
    addq %r12, 0(%r8)
    addq %r13, 8(%r8)
    addq %r14, 16(%r8)
    addq %r15, 24(%r8)
    addq %rbx, 32(%r8)
    addq %rbp, 40(%r8)
    addq %rsi, 48(%r8)
    addq %rdi, 56(%r8)
    addq $128, 648(%rsp)
    decq 656(%rsp)
    jnz .Lblk_cl_sha512_blocks_asm
.Ldone_cl_sha512_blocks_asm:
    movq 664(%rsp), %rsp
#if defined(_WIN64) || defined(__CYGWIN__)
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    ret
#else
    popq %rdi
    popq %rsi
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
#endif

.p2align 5
#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_sha512_blocks_avx512
.def cl_sha512_blocks_avx512; .scl 2; .type 32; .endef
cl_sha512_blocks_avx512:
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
#else
.globl cl_sha512_blocks_avx512
.type cl_sha512_blocks_avx512, @function
cl_sha512_blocks_avx512:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    pushq %rsi
    pushq %rdi
#endif
    movq %rsp, %rax
    andq $-64, %rsp
    subq $704, %rsp
    movq %rax, 664(%rsp)
#if defined(_WIN64) || defined(__CYGWIN__)
    movq %rcx, 640(%rsp)
    movq %rdx, 648(%rsp)
    movq %r8, 656(%rsp)
#else
    movq %rdi, 640(%rsp)
    movq %rsi, 648(%rsp)
    movq %rdx, 656(%rsp)
#endif
    cmpq $0, 656(%rsp)
    je .Ldone_cl_sha512_blocks_avx512
.Lblk_cl_sha512_blocks_avx512:
    movq 648(%rsp), %r8
    vmovdqu .Lsha512_bswap(%rip), %ymm5
    vmovdqu 0(%r8), %ymm0
    vpshufb %ymm5, %ymm0, %ymm0
    vmovdqu %ymm0, 0(%rsp)
    vmovdqu 32(%r8), %ymm0
    vpshufb %ymm5, %ymm0, %ymm0
    vmovdqu %ymm0, 32(%rsp)
    vmovdqu 64(%r8), %ymm0
    vpshufb %ymm5, %ymm0, %ymm0
    vmovdqu %ymm0, 64(%rsp)
    vmovdqu 96(%r8), %ymm0
    vpshufb %ymm5, %ymm0, %ymm0
    vmovdqu %ymm0, 96(%rsp)
    movq 640(%rsp), %r8
    movq 0(%r8), %r12
    movq 8(%r8), %r13
    movq 16(%r8), %r14
    movq 24(%r8), %r15
    movq 32(%r8), %rbx
    movq 40(%r8), %rbp
    movq 48(%r8), %rsi
    movq 56(%r8), %rdi
    movq %r13, %r8
    xorq %r14, %r8
    xorq %r10, %r10
    /* W[16..19]；折进 K[0..] */
    vmovdqu 0(%rsp), %ymm0
    vmovdqu 8(%rsp), %ymm1
    vmovdqu 72(%rsp), %ymm2
    vmovdqu 112(%rsp), %xmm3
    vpaddq .Lsha512_k + 0(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 0(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 128(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 144(%rsp)
    /* round 0 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 0(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 1 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 8(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 2 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 16(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 3 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 24(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[20..23]；折进 K[4..] */
    vmovdqu 32(%rsp), %ymm0
    vmovdqu 40(%rsp), %ymm1
    vmovdqu 104(%rsp), %ymm2
    vmovdqu 144(%rsp), %xmm3
    vpaddq .Lsha512_k + 32(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 32(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 160(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 176(%rsp)
    /* round 4 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 32(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 5 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 40(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 6 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 48(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 7 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 56(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[24..27]；折进 K[8..] */
    vmovdqu 64(%rsp), %ymm0
    vmovdqu 72(%rsp), %ymm1
    vmovdqu 136(%rsp), %ymm2
    vmovdqu 176(%rsp), %xmm3
    vpaddq .Lsha512_k + 64(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 64(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 192(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 208(%rsp)
    /* round 8 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 64(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 9 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 72(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 10 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 80(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 11 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 88(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[28..31]；折进 K[12..] */
    vmovdqu 96(%rsp), %ymm0
    vmovdqu 104(%rsp), %ymm1
    vmovdqu 168(%rsp), %ymm2
    vmovdqu 208(%rsp), %xmm3
    vpaddq .Lsha512_k + 96(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 96(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 224(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 240(%rsp)
    /* round 12 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 96(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 13 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 104(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 14 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 112(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 15 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 120(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[32..35]；折进 K[16..] */
    vmovdqu 128(%rsp), %ymm0
    vmovdqu 136(%rsp), %ymm1
    vmovdqu 200(%rsp), %ymm2
    vmovdqu 240(%rsp), %xmm3
    vpaddq .Lsha512_k + 128(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 128(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 256(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 272(%rsp)
    /* round 16 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 128(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 17 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 136(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 18 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 144(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 19 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 152(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[36..39]；折进 K[20..] */
    vmovdqu 160(%rsp), %ymm0
    vmovdqu 168(%rsp), %ymm1
    vmovdqu 232(%rsp), %ymm2
    vmovdqu 272(%rsp), %xmm3
    vpaddq .Lsha512_k + 160(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 160(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 288(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 304(%rsp)
    /* round 20 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 160(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 21 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 168(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 22 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 176(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 23 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 184(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[40..43]；折进 K[24..] */
    vmovdqu 192(%rsp), %ymm0
    vmovdqu 200(%rsp), %ymm1
    vmovdqu 264(%rsp), %ymm2
    vmovdqu 304(%rsp), %xmm3
    vpaddq .Lsha512_k + 192(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 192(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 320(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 336(%rsp)
    /* round 24 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 192(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 25 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 200(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 26 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 208(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 27 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 216(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[44..47]；折进 K[28..] */
    vmovdqu 224(%rsp), %ymm0
    vmovdqu 232(%rsp), %ymm1
    vmovdqu 296(%rsp), %ymm2
    vmovdqu 336(%rsp), %xmm3
    vpaddq .Lsha512_k + 224(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 224(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 352(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 368(%rsp)
    /* round 28 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 224(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 29 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 232(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 30 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 240(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 31 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 248(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[48..51]；折进 K[32..] */
    vmovdqu 256(%rsp), %ymm0
    vmovdqu 264(%rsp), %ymm1
    vmovdqu 328(%rsp), %ymm2
    vmovdqu 368(%rsp), %xmm3
    vpaddq .Lsha512_k + 256(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 256(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 384(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 400(%rsp)
    /* round 32 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 256(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 33 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 264(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 34 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 272(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 35 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 280(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[52..55]；折进 K[36..] */
    vmovdqu 288(%rsp), %ymm0
    vmovdqu 296(%rsp), %ymm1
    vmovdqu 360(%rsp), %ymm2
    vmovdqu 400(%rsp), %xmm3
    vpaddq .Lsha512_k + 288(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 288(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 416(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 432(%rsp)
    /* round 36 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 288(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 37 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 296(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 38 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 304(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 39 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 312(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[56..59]；折进 K[40..] */
    vmovdqu 320(%rsp), %ymm0
    vmovdqu 328(%rsp), %ymm1
    vmovdqu 392(%rsp), %ymm2
    vmovdqu 432(%rsp), %xmm3
    vpaddq .Lsha512_k + 320(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 320(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 448(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 464(%rsp)
    /* round 40 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 320(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 41 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 328(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 42 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 336(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 43 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 344(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[60..63]；折进 K[44..] */
    vmovdqu 352(%rsp), %ymm0
    vmovdqu 360(%rsp), %ymm1
    vmovdqu 424(%rsp), %ymm2
    vmovdqu 464(%rsp), %xmm3
    vpaddq .Lsha512_k + 352(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 352(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 480(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 496(%rsp)
    /* round 44 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 352(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 45 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 360(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 46 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 368(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 47 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 376(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[64..67]；折进 K[48..] */
    vmovdqu 384(%rsp), %ymm0
    vmovdqu 392(%rsp), %ymm1
    vmovdqu 456(%rsp), %ymm2
    vmovdqu 496(%rsp), %xmm3
    vpaddq .Lsha512_k + 384(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 384(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 512(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 528(%rsp)
    /* round 48 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 384(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 49 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 392(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 50 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 400(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 51 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 408(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[68..71]；折进 K[52..] */
    vmovdqu 416(%rsp), %ymm0
    vmovdqu 424(%rsp), %ymm1
    vmovdqu 488(%rsp), %ymm2
    vmovdqu 528(%rsp), %xmm3
    vpaddq .Lsha512_k + 416(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 416(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 544(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 560(%rsp)
    /* round 52 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 416(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 53 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 424(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 54 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 432(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 55 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 440(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* W[72..75]；折进 K[56..] */
    vmovdqu 448(%rsp), %ymm0
    vmovdqu 456(%rsp), %ymm1
    vmovdqu 520(%rsp), %ymm2
    vmovdqu 560(%rsp), %xmm3
    vpaddq .Lsha512_k + 448(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 448(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 576(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 592(%rsp)
    /* round 56 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 448(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 57 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 456(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 58 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 464(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 59 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 472(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* W[76..79]；折进 K[60..] */
    vmovdqu 480(%rsp), %ymm0
    vmovdqu 488(%rsp), %ymm1
    vmovdqu 552(%rsp), %ymm2
    vmovdqu 592(%rsp), %xmm3
    vpaddq .Lsha512_k + 480(%rip), %ymm0, %ymm4
    vmovdqu %ymm4, 480(%rsp)
    vprorq $1, %ymm1, %ymm4
    vprorq $8, %ymm1, %ymm5
    vpsrlq $7, %ymm1, %ymm1
    vpternlogq $0x96, %ymm1, %ymm5, %ymm4
    vpaddq %ymm2, %ymm0, %ymm0
    vpaddq %ymm4, %ymm0, %ymm0
    vprorq $19, %xmm3, %xmm4
    vprorq $61, %xmm3, %xmm5
    vpsrlq $6, %xmm3, %xmm3
    vpternlogq $0x96, %xmm3, %xmm5, %xmm4
    vpaddq %xmm4, %xmm0, %xmm1
    vmovdqu %xmm1, 608(%rsp)
    vprorq $19, %xmm1, %xmm4
    vprorq $61, %xmm1, %xmm5
    vpsrlq $6, %xmm1, %xmm1
    vpternlogq $0x96, %xmm1, %xmm5, %xmm4
    vextracti128 $1, %ymm0, %xmm2
    vpaddq %xmm4, %xmm2, %xmm2
    vmovdqu %xmm2, 624(%rsp)
    /* round 60 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 480(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 61 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 488(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 62 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 496(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 63 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 504(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    vmovdqu 512(%rsp), %ymm0
    vpaddq .Lsha512_k + 512(%rip), %ymm0, %ymm0
    vmovdqu %ymm0, 512(%rsp)
    vmovdqu 544(%rsp), %ymm0
    vpaddq .Lsha512_k + 544(%rip), %ymm0, %ymm0
    vmovdqu %ymm0, 544(%rsp)
    vmovdqu 576(%rsp), %ymm0
    vpaddq .Lsha512_k + 576(%rip), %ymm0, %ymm0
    vmovdqu %ymm0, 576(%rsp)
    vmovdqu 608(%rsp), %ymm0
    vpaddq .Lsha512_k + 608(%rip), %ymm0, %ymm0
    vmovdqu %ymm0, 608(%rsp)
    /* round 64 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 512(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 65 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 520(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 66 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 528(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 67 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 536(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* round 68 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 544(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 69 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 552(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 70 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 560(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 71 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 568(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    /* round 72 */
    rorxq $14, %rbx, %rax
    addq %r10, %r12
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    addq 576(%rsp), %rdi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    andnq %rsi, %rbx, %rdx
    xorq %rdx, %rcx
    addq %rdi, %rcx
    addq %rcx, %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    xorq %r13, %rdx
    andq %rdx, %r8
    xorq %r13, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r15
    movq %rax, %rdi
    movq %rcx, %r10
    /* round 73 */
    rorxq $14, %r15, %rax
    addq %r10, %rdi
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    addq 584(%rsp), %rsi
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    andnq %rbp, %r15, %rdx
    xorq %rdx, %rcx
    addq %rsi, %rcx
    addq %rcx, %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    xorq %r12, %rdx
    andq %rdx, %r8
    xorq %r12, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r14
    movq %rax, %rsi
    movq %rcx, %r10
    /* round 74 */
    rorxq $14, %r14, %rax
    addq %r10, %rsi
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    addq 592(%rsp), %rbp
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    andnq %rbx, %r14, %rdx
    xorq %rdx, %rcx
    addq %rbp, %rcx
    addq %rcx, %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    xorq %rdi, %rdx
    andq %rdx, %r8
    xorq %rdi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r13
    movq %rax, %rbp
    movq %rcx, %r10
    /* round 75 */
    rorxq $14, %r13, %rax
    addq %r10, %rbp
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    addq 600(%rsp), %rbx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    andnq %r15, %r13, %rdx
    xorq %rdx, %rcx
    addq %rbx, %rcx
    addq %rcx, %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    xorq %rsi, %rdx
    andq %rdx, %r8
    xorq %rsi, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %r12
    movq %rax, %rbx
    movq %rcx, %r10
    /* round 76 */
    rorxq $14, %r12, %rax
    addq %r10, %rbx
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    addq 608(%rsp), %r15
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    andnq %r14, %r12, %rdx
    xorq %rdx, %rcx
    addq %r15, %rcx
    addq %rcx, %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    xorq %rbp, %rdx
    andq %rdx, %r8
    xorq %rbp, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rdi
    movq %rax, %r15
    movq %rcx, %r10
    /* round 77 */
    rorxq $14, %rdi, %rax
    addq %r10, %r15
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    addq 616(%rsp), %r14
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    andnq %r13, %rdi, %rdx
    xorq %rdx, %rcx
    addq %r14, %rcx
    addq %rcx, %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    xorq %rbx, %rdx
    andq %rdx, %r8
    xorq %rbx, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rsi
    movq %rax, %r14
    movq %rcx, %r10
    /* round 78 */
    rorxq $14, %rsi, %rax
    addq %r10, %r14
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    addq 624(%rsp), %r13
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    andnq %r12, %rsi, %rdx
    xorq %rdx, %rcx
    addq %r13, %rcx
    addq %rcx, %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    xorq %r15, %rdx
    andq %rdx, %r8
    xorq %r15, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbp
    movq %rax, %r13
    movq %rcx, %r10
    /* round 79 */
    rorxq $14, %rbp, %rax
    addq %r10, %r13
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    addq 632(%rsp), %r12
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    andnq %rdi, %rbp, %rdx
    xorq %rdx, %rcx
    addq %r12, %rcx
    addq %rcx, %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    xorq %r14, %rdx
    andq %rdx, %r8
    xorq %r14, %r8
    addq %r8, %rcx
    movq %rdx, %r8
    addq %rax, %rbx
    movq %rax, %r12
    movq %rcx, %r10
    addq %r10, %r12
    movq 640(%rsp), %r8
    addq %r12, 0(%r8)
    addq %r13, 8(%r8)
    addq %r14, 16(%r8)
    addq %r15, 24(%r8)
    addq %rbx, 32(%r8)
    addq %rbp, 40(%r8)
    addq %rsi, 48(%r8)
    addq %rdi, 56(%r8)
    addq $128, 648(%rsp)
    decq 656(%rsp)
    jnz .Lblk_cl_sha512_blocks_avx512
.Ldone_cl_sha512_blocks_avx512:
    vzeroupper
    movq 664(%rsp), %rsp
#if defined(_WIN64) || defined(__CYGWIN__)
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbp
    popq %rbx
    ret
#else
    popq %rdi
    popq %rsi
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
#endif

#endif
#endif
