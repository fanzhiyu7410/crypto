/* cryptolib SHA-256 BMI2 + SHA-NI asm (self-authored, single-stream) */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.arch generic64
.arch .bmi
.arch .bmi2
.arch .sse4.1
.arch .sha
.text
#if defined(_WIN32)
.section .rdata,"dr"
#else
.section .rodata
#endif
.p2align 5
K256_BMI2:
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
SHA256_NI_MASK:
    .quad 0x0c0d0e0f08090a0b, 0x0405060700010203
SHA256_NI_K00:
    .quad 0x71374491428A2F98, 0xE9B5DBA5B5C0FBCF
SHA256_NI_K01:
    .quad 0x59F111F13956C25B, 0xAB1C5ED5923F82A4
SHA256_NI_K02:
    .quad 0x12835B01D807AA98, 0x550C7DC3243185BE
SHA256_NI_K03:
    .quad 0x80DEB1FE72BE5D74, 0xC19BF1749BDC06A7
SHA256_NI_K04:
    .quad 0xEFBE4786E49B69C1, 0x240CA1CC0FC19DC6
SHA256_NI_K05:
    .quad 0x4A7484AA2DE92C6F, 0x76F988DA5CB0A9DC
SHA256_NI_K06:
    .quad 0xA831C66D983E5152, 0xBF597FC7B00327C8
SHA256_NI_K07:
    .quad 0xD5A79147C6E00BF3, 0x1429296706CA6351
SHA256_NI_K08:
    .quad 0x2E1B213827B70A85, 0x53380D134D2C6DFC
SHA256_NI_K09:
    .quad 0x766A0ABB650A7354, 0x92722C8581C2C92E
SHA256_NI_K10:
    .quad 0xA81A664BA2BFE8A1, 0xC76C51A3C24B8B70
SHA256_NI_K11:
    .quad 0xD6990624D192E819, 0x106AA070F40E3585
SHA256_NI_K12:
    .quad 0x1E376C0819A4C116, 0x34B0BCB52748774C
SHA256_NI_K13:
    .quad 0x4ED8AA4A391C0CB3, 0x682E6FF35B9CCA4F
SHA256_NI_K14:
    .quad 0x78A5636F748F82EE, 0x8CC7020884C87814
SHA256_NI_K15:
    .quad 0xA4506CEB90BEFFFA, 0xC67178F2BEF9A3F7
.text
.p2align 5
#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_sha256_blocks_asm
.def cl_sha256_blocks_asm; .scl 2; .type 32; .endef
cl_sha256_blocks_asm:
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $128, %rsp
    movq %rcx, 96(%rsp)
    movq %rdx, 104(%rsp)
    movq %r8, 112(%rsp)
#else
.globl cl_sha256_blocks_asm
.type cl_sha256_blocks_asm, @function
cl_sha256_blocks_asm:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    pushq %rsi
    pushq %rdi
    subq $128, %rsp
    movq %rdi, 96(%rsp)
    movq %rsi, 104(%rsp)
    movq %rdx, 112(%rsp)
#endif
    cmpq $0, 112(%rsp)
    je .Lsha256_done
    movq 96(%rsp), %r8
    movl 0(%r8), %r12d
    movl 4(%r8), %r13d
    movl 8(%r8), %r14d
    movl 12(%r8), %r15d
    movl 16(%r8), %ebx
    movl 20(%r8), %ebp
    movl 24(%r8), %esi
    movl 28(%r8), %edi
.Lsha256_block:
    movq 104(%rsp), %r8
    cmpq $1, 112(%rsp)
    jbe 1f
    prefetcht0 64(%r8)
1:
    movl %r12d, 64(%rsp)
    movl %r13d, 68(%rsp)
    movl %r14d, 72(%rsp)
    movl %r15d, 76(%rsp)
    movl %ebx, 80(%rsp)
    movl %ebp, 84(%rsp)
    movl %esi, 88(%rsp)
    movl %edi, 92(%rsp)
    movl 0(%r8), %eax
    bswapl %eax
    movl %eax, 0(%rsp)
    movl 4(%r8), %eax
    bswapl %eax
    movl %eax, 4(%rsp)
    movl 8(%r8), %eax
    bswapl %eax
    movl %eax, 8(%rsp)
    movl 12(%r8), %eax
    bswapl %eax
    movl %eax, 12(%rsp)
    movl 16(%r8), %eax
    bswapl %eax
    movl %eax, 16(%rsp)
    movl 20(%r8), %eax
    bswapl %eax
    movl %eax, 20(%rsp)
    movl 24(%r8), %eax
    bswapl %eax
    movl %eax, 24(%rsp)
    movl 28(%r8), %eax
    bswapl %eax
    movl %eax, 28(%rsp)
    movl 32(%r8), %eax
    bswapl %eax
    movl %eax, 32(%rsp)
    movl 36(%r8), %eax
    bswapl %eax
    movl %eax, 36(%rsp)
    movl 40(%r8), %eax
    bswapl %eax
    movl %eax, 40(%rsp)
    movl 44(%r8), %eax
    bswapl %eax
    movl %eax, 44(%rsp)
    movl 48(%r8), %eax
    bswapl %eax
    movl %eax, 48(%rsp)
    movl 52(%r8), %eax
    bswapl %eax
    movl %eax, 52(%rsp)
    movl 56(%r8), %eax
    bswapl %eax
    movl %eax, 56(%rsp)
    movl 60(%r8), %eax
    bswapl %eax
    movl %eax, 60(%rsp)
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+0(%rip), %eax
    addl 0(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+4(%rip), %eax
    addl 4(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+8(%rip), %eax
    addl 8(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+12(%rip), %eax
    addl 12(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+16(%rip), %eax
    addl 16(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+20(%rip), %eax
    addl 20(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+24(%rip), %eax
    addl 24(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+28(%rip), %eax
    addl 28(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+32(%rip), %eax
    addl 32(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+36(%rip), %eax
    addl 36(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+40(%rip), %eax
    addl 40(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+44(%rip), %eax
    addl 44(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+48(%rip), %eax
    addl 48(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+52(%rip), %eax
    addl 52(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+56(%rip), %eax
    addl 56(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+60(%rip), %eax
    addl 60(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    movl 4(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 56(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 0(%rsp), %eax
    addl 36(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 0(%rsp)
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+64(%rip), %eax
    addl 0(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    movl 8(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 60(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 4(%rsp), %eax
    addl 40(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 4(%rsp)
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+68(%rip), %eax
    addl 4(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    movl 12(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 0(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 8(%rsp), %eax
    addl 44(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 8(%rsp)
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+72(%rip), %eax
    addl 8(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    movl 16(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 4(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 12(%rsp), %eax
    addl 48(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 12(%rsp)
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+76(%rip), %eax
    addl 12(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    movl 20(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 8(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 16(%rsp), %eax
    addl 52(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 16(%rsp)
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+80(%rip), %eax
    addl 16(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    movl 24(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 12(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 20(%rsp), %eax
    addl 56(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 20(%rsp)
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+84(%rip), %eax
    addl 20(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    movl 28(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 16(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 24(%rsp), %eax
    addl 60(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 24(%rsp)
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+88(%rip), %eax
    addl 24(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    movl 32(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 20(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 28(%rsp), %eax
    addl 0(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 28(%rsp)
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+92(%rip), %eax
    addl 28(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    movl 36(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 24(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 32(%rsp), %eax
    addl 4(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 32(%rsp)
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+96(%rip), %eax
    addl 32(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    movl 40(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 28(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 36(%rsp), %eax
    addl 8(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 36(%rsp)
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+100(%rip), %eax
    addl 36(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    movl 44(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 32(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 40(%rsp), %eax
    addl 12(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 40(%rsp)
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+104(%rip), %eax
    addl 40(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    movl 48(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 36(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 44(%rsp), %eax
    addl 16(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 44(%rsp)
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+108(%rip), %eax
    addl 44(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    movl 52(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 40(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 48(%rsp), %eax
    addl 20(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 48(%rsp)
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+112(%rip), %eax
    addl 48(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    movl 56(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 44(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 52(%rsp), %eax
    addl 24(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 52(%rsp)
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+116(%rip), %eax
    addl 52(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    movl 60(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 48(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 56(%rsp), %eax
    addl 28(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 56(%rsp)
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+120(%rip), %eax
    addl 56(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    movl 0(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 52(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 60(%rsp), %eax
    addl 32(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 60(%rsp)
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+124(%rip), %eax
    addl 60(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    movl 4(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 56(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 0(%rsp), %eax
    addl 36(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 0(%rsp)
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+128(%rip), %eax
    addl 0(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    movl 8(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 60(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 4(%rsp), %eax
    addl 40(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 4(%rsp)
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+132(%rip), %eax
    addl 4(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    movl 12(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 0(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 8(%rsp), %eax
    addl 44(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 8(%rsp)
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+136(%rip), %eax
    addl 8(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    movl 16(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 4(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 12(%rsp), %eax
    addl 48(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 12(%rsp)
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+140(%rip), %eax
    addl 12(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    movl 20(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 8(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 16(%rsp), %eax
    addl 52(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 16(%rsp)
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+144(%rip), %eax
    addl 16(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    movl 24(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 12(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 20(%rsp), %eax
    addl 56(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 20(%rsp)
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+148(%rip), %eax
    addl 20(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    movl 28(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 16(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 24(%rsp), %eax
    addl 60(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 24(%rsp)
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+152(%rip), %eax
    addl 24(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    movl 32(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 20(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 28(%rsp), %eax
    addl 0(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 28(%rsp)
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+156(%rip), %eax
    addl 28(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    movl 36(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 24(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 32(%rsp), %eax
    addl 4(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 32(%rsp)
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+160(%rip), %eax
    addl 32(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    movl 40(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 28(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 36(%rsp), %eax
    addl 8(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 36(%rsp)
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+164(%rip), %eax
    addl 36(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    movl 44(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 32(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 40(%rsp), %eax
    addl 12(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 40(%rsp)
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+168(%rip), %eax
    addl 40(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    movl 48(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 36(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 44(%rsp), %eax
    addl 16(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 44(%rsp)
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+172(%rip), %eax
    addl 44(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    movl 52(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 40(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 48(%rsp), %eax
    addl 20(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 48(%rsp)
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+176(%rip), %eax
    addl 48(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    movl 56(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 44(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 52(%rsp), %eax
    addl 24(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 52(%rsp)
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+180(%rip), %eax
    addl 52(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    movl 60(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 48(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 56(%rsp), %eax
    addl 28(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 56(%rsp)
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+184(%rip), %eax
    addl 56(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    movl 0(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 52(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 60(%rsp), %eax
    addl 32(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 60(%rsp)
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+188(%rip), %eax
    addl 60(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    movl 4(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 56(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 0(%rsp), %eax
    addl 36(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 0(%rsp)
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+192(%rip), %eax
    addl 0(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    movl 8(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 60(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 4(%rsp), %eax
    addl 40(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 4(%rsp)
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+196(%rip), %eax
    addl 4(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    movl 12(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 0(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 8(%rsp), %eax
    addl 44(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 8(%rsp)
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+200(%rip), %eax
    addl 8(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    movl 16(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 4(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 12(%rsp), %eax
    addl 48(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 12(%rsp)
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+204(%rip), %eax
    addl 12(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    movl 20(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 8(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 16(%rsp), %eax
    addl 52(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 16(%rsp)
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+208(%rip), %eax
    addl 16(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    movl 24(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 12(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 20(%rsp), %eax
    addl 56(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 20(%rsp)
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+212(%rip), %eax
    addl 20(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    movl 28(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 16(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 24(%rsp), %eax
    addl 60(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 24(%rsp)
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+216(%rip), %eax
    addl 24(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    movl 32(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 20(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 28(%rsp), %eax
    addl 0(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 28(%rsp)
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+220(%rip), %eax
    addl 28(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    movl 36(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 24(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 32(%rsp), %eax
    addl 4(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 32(%rsp)
    rorxl $6, %ebx, %eax
    rorxl $11, %ebx, %ecx
    rorxl $25, %ebx, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebx, %ecx
    andl %ebp, %ecx
    andnl %esi, %ebx, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %edi, %eax
    addl K256_BMI2+224(%rip), %eax
    addl 32(%rsp), %eax
    rorxl $2, %r12d, %ecx
    rorxl $13, %r12d, %edx
    rorxl $22, %r12d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r12d, %edx
    andl %r13d, %edx
    movl %r12d, %r9d
    andl %r14d, %r9d
    movl %r13d, %r10d
    andl %r14d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r15d
    addl %ecx, %eax
    movl %eax, %edi
    movl 40(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 28(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 36(%rsp), %eax
    addl 8(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 36(%rsp)
    rorxl $6, %r15d, %eax
    rorxl $11, %r15d, %ecx
    rorxl $25, %r15d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r15d, %ecx
    andl %ebx, %ecx
    andnl %ebp, %r15d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %esi, %eax
    addl K256_BMI2+228(%rip), %eax
    addl 36(%rsp), %eax
    rorxl $2, %edi, %ecx
    rorxl $13, %edi, %edx
    rorxl $22, %edi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %edi, %edx
    andl %r12d, %edx
    movl %edi, %r9d
    andl %r13d, %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r14d
    addl %ecx, %eax
    movl %eax, %esi
    movl 44(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 32(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 40(%rsp), %eax
    addl 12(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 40(%rsp)
    rorxl $6, %r14d, %eax
    rorxl $11, %r14d, %ecx
    rorxl $25, %r14d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r14d, %ecx
    andl %r15d, %ecx
    andnl %ebx, %r14d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebp, %eax
    addl K256_BMI2+232(%rip), %eax
    addl 40(%rsp), %eax
    rorxl $2, %esi, %ecx
    rorxl $13, %esi, %edx
    rorxl $22, %esi, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %esi, %edx
    andl %edi, %edx
    movl %esi, %r9d
    andl %r12d, %r9d
    movl %edi, %r10d
    andl %r12d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r13d
    addl %ecx, %eax
    movl %eax, %ebp
    movl 48(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 36(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 44(%rsp), %eax
    addl 16(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 44(%rsp)
    rorxl $6, %r13d, %eax
    rorxl $11, %r13d, %ecx
    rorxl $25, %r13d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r13d, %ecx
    andl %r14d, %ecx
    andnl %r15d, %r13d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %ebx, %eax
    addl K256_BMI2+236(%rip), %eax
    addl 44(%rsp), %eax
    rorxl $2, %ebp, %ecx
    rorxl $13, %ebp, %edx
    rorxl $22, %ebp, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebp, %edx
    andl %esi, %edx
    movl %ebp, %r9d
    andl %edi, %r9d
    movl %esi, %r10d
    andl %edi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %r12d
    addl %ecx, %eax
    movl %eax, %ebx
    movl 52(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 40(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 48(%rsp), %eax
    addl 20(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 48(%rsp)
    rorxl $6, %r12d, %eax
    rorxl $11, %r12d, %ecx
    rorxl $25, %r12d, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %r12d, %ecx
    andl %r13d, %ecx
    andnl %r14d, %r12d, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r15d, %eax
    addl K256_BMI2+240(%rip), %eax
    addl 48(%rsp), %eax
    rorxl $2, %ebx, %ecx
    rorxl $13, %ebx, %edx
    rorxl $22, %ebx, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %ebx, %edx
    andl %ebp, %edx
    movl %ebx, %r9d
    andl %esi, %r9d
    movl %ebp, %r10d
    andl %esi, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %edi
    addl %ecx, %eax
    movl %eax, %r15d
    movl 56(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 44(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 52(%rsp), %eax
    addl 24(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 52(%rsp)
    rorxl $6, %edi, %eax
    rorxl $11, %edi, %ecx
    rorxl $25, %edi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %edi, %ecx
    andl %r12d, %ecx
    andnl %r13d, %edi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r14d, %eax
    addl K256_BMI2+244(%rip), %eax
    addl 52(%rsp), %eax
    rorxl $2, %r15d, %ecx
    rorxl $13, %r15d, %edx
    rorxl $22, %r15d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r15d, %edx
    andl %ebx, %edx
    movl %r15d, %r9d
    andl %ebp, %r9d
    movl %ebx, %r10d
    andl %ebp, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %esi
    addl %ecx, %eax
    movl %eax, %r14d
    movl 60(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 48(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 56(%rsp), %eax
    addl 28(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 56(%rsp)
    rorxl $6, %esi, %eax
    rorxl $11, %esi, %ecx
    rorxl $25, %esi, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %esi, %ecx
    andl %edi, %ecx
    andnl %r12d, %esi, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r13d, %eax
    addl K256_BMI2+248(%rip), %eax
    addl 56(%rsp), %eax
    rorxl $2, %r14d, %ecx
    rorxl $13, %r14d, %edx
    rorxl $22, %r14d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r14d, %edx
    andl %r15d, %edx
    movl %r14d, %r9d
    andl %ebx, %r9d
    movl %r15d, %r10d
    andl %ebx, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebp
    addl %ecx, %eax
    movl %eax, %r13d
    movl 0(%rsp), %eax
    rorxl $7, %eax, %ecx
    rorxl $18, %eax, %edx
    shrl $3, %eax
    xorl %ecx, %edx
    xorl %edx, %eax
    movl 52(%rsp), %ecx
    rorxl $17, %ecx, %edx
    rorxl $19, %ecx, %r9d
    shrl $10, %ecx
    xorl %edx, %r9d
    xorl %r9d, %ecx
    addl 60(%rsp), %eax
    addl 32(%rsp), %eax
    addl %ecx, %eax
    movl %eax, 60(%rsp)
    rorxl $6, %ebp, %eax
    rorxl $11, %ebp, %ecx
    rorxl $25, %ebp, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    movl %ebp, %ecx
    andl %esi, %ecx
    andnl %edi, %ebp, %edx
    xorl %edx, %ecx
    addl %ecx, %eax
    addl %r12d, %eax
    addl K256_BMI2+252(%rip), %eax
    addl 60(%rsp), %eax
    rorxl $2, %r13d, %ecx
    rorxl $13, %r13d, %edx
    rorxl $22, %r13d, %r9d
    xorl %edx, %ecx
    xorl %r9d, %ecx
    movl %r13d, %edx
    andl %r14d, %edx
    movl %r13d, %r9d
    andl %r15d, %r9d
    movl %r14d, %r10d
    andl %r15d, %r10d
    xorl %r9d, %edx
    xorl %r10d, %edx
    addl %edx, %ecx
    addl %eax, %ebx
    addl %ecx, %eax
    movl %eax, %r12d
    addl 64(%rsp), %r12d
    addl 68(%rsp), %r13d
    addl 72(%rsp), %r14d
    addl 76(%rsp), %r15d
    addl 80(%rsp), %ebx
    addl 84(%rsp), %ebp
    addl 88(%rsp), %esi
    addl 92(%rsp), %edi
    addq $64, 104(%rsp)
    decq 112(%rsp)
    jnz .Lsha256_block
    movq 96(%rsp), %r8
    movl %r12d, 0(%r8)
    movl %r13d, 4(%r8)
    movl %r14d, 8(%r8)
    movl %r15d, 12(%r8)
    movl %ebx, 16(%r8)
    movl %ebp, 20(%r8)
    movl %esi, 24(%r8)
    movl %edi, 28(%r8)
.Lsha256_done:
#if defined(_WIN64) || defined(__CYGWIN__)
    addq $128, %rsp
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
    addq $128, %rsp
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
#endif /* GNUC */
#endif /* x86_64 */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
