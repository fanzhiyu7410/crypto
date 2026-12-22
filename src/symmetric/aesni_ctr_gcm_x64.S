/* cryptolib AES-NI CTR/GCM bulk (self-authored, CTR||GHASH+Karatsuba) */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.arch generic64
.arch .aes
.arch .sse4.1
.arch .ssse3
.arch .pclmul
#if defined(_WIN64) || defined(__CYGWIN__)
.section .rdata,"dr"
#else
.section .rodata
#endif
.p2align 4
AESNI_BSWAP:
    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0
.text
.p2align 5
#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_aesni_ctr32_xor8
.def cl_aesni_ctr32_xor8; .scl 2; .type 32; .endef
cl_aesni_ctr32_xor8:
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $176, %rsp
    movdqa %xmm6, 0(%rsp)
    movdqa %xmm7, 16(%rsp)
    movdqa %xmm8, 32(%rsp)
    movdqa %xmm9, 48(%rsp)
    movdqa %xmm10, 64(%rsp)
    movdqa %xmm11, 80(%rsp)
    movdqa %xmm12, 96(%rsp)
    movdqa %xmm13, 112(%rsp)
    movdqa %xmm14, 128(%rsp)
    movdqa %xmm15, 144(%rsp)
    movq %rcx, %rsi
    movl %edx, %ebx
    movq 272(%rsp), %rdi
    movq %r8, %r10
    movq %r9, %r11
    movq $8, %r12
    cmpq $8, %r12
    jb .Lctr_done_ctr32w8
    cmpl $10, %ebx
    je .Lctr_l10_ctr32w8
    cmpl $14, %ebx
    je .Lctr_l14_ctr32w8
.Lctr_loop_ctr32w8:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctr32w8:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctr32w8
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctr32w8
.Lenc_last_c_ctr32w8:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctr32w8
    jmp .Lctr_done_ctr32w8
.Lctr_l10_ctr32w8:
.Lctr_loop10_ctr32w8:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctr32w8
    jmp .Lctr_done_ctr32w8
.Lctr_l14_ctr32w8:
.Lctr_loop14_ctr32w8:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctr32w8
.Lctr_done_ctr32w8:
    movdqa 0(%rsp), %xmm6
    movdqa 16(%rsp), %xmm7
    movdqa 32(%rsp), %xmm8
    movdqa 48(%rsp), %xmm9
    movdqa 64(%rsp), %xmm10
    movdqa 80(%rsp), %xmm11
    movdqa 96(%rsp), %xmm12
    movdqa 112(%rsp), %xmm13
    movdqa 128(%rsp), %xmm14
    movdqa 144(%rsp), %xmm15
    addq $176, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.globl cl_aesni_ctr32_xor_n
.def cl_aesni_ctr32_xor_n; .scl 2; .type 32; .endef
cl_aesni_ctr32_xor_n:
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $176, %rsp
    movdqa %xmm6, 0(%rsp)
    movdqa %xmm7, 16(%rsp)
    movdqa %xmm8, 32(%rsp)
    movdqa %xmm9, 48(%rsp)
    movdqa %xmm10, 64(%rsp)
    movdqa %xmm11, 80(%rsp)
    movdqa %xmm12, 96(%rsp)
    movdqa %xmm13, 112(%rsp)
    movdqa %xmm14, 128(%rsp)
    movdqa %xmm15, 144(%rsp)
    movq %rcx, %rsi
    movl %edx, %ebx
    movq %r8, %r10
    movq %r9, %r11
    movq 272(%rsp), %rdi
    movq 280(%rsp), %r12
    cmpq $8, %r12
    jb .Lctr_done_ctr32wn
    cmpl $10, %ebx
    je .Lctr_l10_ctr32wn
    cmpl $14, %ebx
    je .Lctr_l14_ctr32wn
.Lctr_loop_ctr32wn:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctr32wn:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctr32wn
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctr32wn
.Lenc_last_c_ctr32wn:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctr32wn
    jmp .Lctr_done_ctr32wn
.Lctr_l10_ctr32wn:
.Lctr_loop10_ctr32wn:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctr32wn
    jmp .Lctr_done_ctr32wn
.Lctr_l14_ctr32wn:
.Lctr_loop14_ctr32wn:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctr32wn
.Lctr_done_ctr32wn:
    movdqa 0(%rsp), %xmm6
    movdqa 16(%rsp), %xmm7
    movdqa 32(%rsp), %xmm8
    movdqa 48(%rsp), %xmm9
    movdqa 64(%rsp), %xmm10
    movdqa 80(%rsp), %xmm11
    movdqa 96(%rsp), %xmm12
    movdqa 112(%rsp), %xmm13
    movdqa 128(%rsp), %xmm14
    movdqa 144(%rsp), %xmm15
    addq $176, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.globl cl_aesni_ctr_xor8
.def cl_aesni_ctr_xor8; .scl 2; .type 32; .endef
cl_aesni_ctr_xor8:
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $176, %rsp
    movdqa %xmm6, 0(%rsp)
    movdqa %xmm7, 16(%rsp)
    movdqa %xmm8, 32(%rsp)
    movdqa %xmm9, 48(%rsp)
    movdqa %xmm10, 64(%rsp)
    movdqa %xmm11, 80(%rsp)
    movdqa %xmm12, 96(%rsp)
    movdqa %xmm13, 112(%rsp)
    movdqa %xmm14, 128(%rsp)
    movdqa %xmm15, 144(%rsp)
    movq %rcx, %rsi
    movl %edx, %ebx
    movq 272(%rsp), %rdi
    movq %r8, %r10
    movq %r9, %r11
    movq $8, %r12
    cmpq $8, %r12
    jb .Lctr_done_ctrw8
    cmpl $10, %ebx
    je .Lctr_l10_ctrw8
    cmpl $14, %ebx
    je .Lctr_l14_ctrw8
.Lctr_loop_ctrw8:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctrw8:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctrw8
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctrw8
.Lenc_last_c_ctrw8:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctrw8
    jmp .Lctr_done_ctrw8
.Lctr_l10_ctrw8:
.Lctr_loop10_ctrw8:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctrw8
    jmp .Lctr_done_ctrw8
.Lctr_l14_ctrw8:
.Lctr_loop14_ctrw8:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctrw8
.Lctr_done_ctrw8:
    movdqa 0(%rsp), %xmm6
    movdqa 16(%rsp), %xmm7
    movdqa 32(%rsp), %xmm8
    movdqa 48(%rsp), %xmm9
    movdqa 64(%rsp), %xmm10
    movdqa 80(%rsp), %xmm11
    movdqa 96(%rsp), %xmm12
    movdqa 112(%rsp), %xmm13
    movdqa 128(%rsp), %xmm14
    movdqa 144(%rsp), %xmm15
    addq $176, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.globl cl_aesni_ctr_xor_n
.def cl_aesni_ctr_xor_n; .scl 2; .type 32; .endef
cl_aesni_ctr_xor_n:
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $176, %rsp
    movdqa %xmm6, 0(%rsp)
    movdqa %xmm7, 16(%rsp)
    movdqa %xmm8, 32(%rsp)
    movdqa %xmm9, 48(%rsp)
    movdqa %xmm10, 64(%rsp)
    movdqa %xmm11, 80(%rsp)
    movdqa %xmm12, 96(%rsp)
    movdqa %xmm13, 112(%rsp)
    movdqa %xmm14, 128(%rsp)
    movdqa %xmm15, 144(%rsp)
    movq %rcx, %rsi
    movl %edx, %ebx
    movq %r8, %r10
    movq %r9, %r11
    movq 272(%rsp), %rdi
    movq 280(%rsp), %r12
    cmpq $8, %r12
    jb .Lctr_done_ctrwn
    cmpl $10, %ebx
    je .Lctr_l10_ctrwn
    cmpl $14, %ebx
    je .Lctr_l14_ctrwn
.Lctr_loop_ctrwn:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctrwn:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctrwn
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctrwn
.Lenc_last_c_ctrwn:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctrwn
    jmp .Lctr_done_ctrwn
.Lctr_l10_ctrwn:
.Lctr_loop10_ctrwn:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctrwn
    jmp .Lctr_done_ctrwn
.Lctr_l14_ctrwn:
.Lctr_loop14_ctrwn:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctrwn
.Lctr_done_ctrwn:
    movdqa 0(%rsp), %xmm6
    movdqa 16(%rsp), %xmm7
    movdqa 32(%rsp), %xmm8
    movdqa 48(%rsp), %xmm9
    movdqa 64(%rsp), %xmm10
    movdqa 80(%rsp), %xmm11
    movdqa 96(%rsp), %xmm12
    movdqa 112(%rsp), %xmm13
    movdqa 128(%rsp), %xmm14
    movdqa 144(%rsp), %xmm15
    addq $176, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
.globl cl_aesni_gcm_crypt8
.def cl_aesni_gcm_crypt8; .scl 2; .type 32; .endef
cl_aesni_gcm_crypt8:
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $320, %rsp
    movdqa %xmm6, 0(%rsp)
    movdqa %xmm7, 16(%rsp)
    movdqa %xmm8, 32(%rsp)
    movdqa %xmm9, 48(%rsp)
    movdqa %xmm10, 64(%rsp)
    movdqa %xmm11, 80(%rsp)
    movdqa %xmm12, 96(%rsp)
    movdqa %xmm13, 112(%rsp)
    movdqa %xmm14, 128(%rsp)
    movdqa %xmm15, 144(%rsp)
    movq %rcx, %r15
    cmpq $0, 80(%r15)
    jne 1f
    movq $128, 80(%r15)
1:
    movq 0(%r15), %rsi
    movq 8(%r15), %r11
    movq 16(%r15), %rdi
    movq 24(%r15), %r10
    movq 32(%r15), %r12
    movq 40(%r15), %r13
    movq 48(%r15), %r8
    movq 56(%r15), %r9
    movl 64(%r15), %ebx
    movl 68(%r15), %r14d
    movq 80(%r15), %rcx
    xorq %r15, %r15
    movq 0(%r8), %rax
    movq 0(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 176(%rsp)
    movq 8(%r8), %rax
    movq 8(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 192(%rsp)
    movq 16(%r8), %rax
    movq 16(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 208(%rsp)
    movq 24(%r8), %rax
    movq 24(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 224(%rsp)
    movq 32(%r8), %rax
    movq 32(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 240(%rsp)
    movq 40(%r8), %rax
    movq 40(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 256(%rsp)
    movq 48(%r8), %rax
    movq 48(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 272(%rsp)
    movq 56(%r8), %rax
    movq 56(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 288(%rsp)
    cmpq $128, %rcx
    jb .Lgcm_flush_gcmw
.Lgcm_loop_gcmw:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    testq %r15, %r15
    jz .Lgcm_aes_only_gcmw
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 304(%rsp)
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
    cmpl $10, %ebx
    je .Lgcm_p10_gcmw
    cmpl $14, %ebx
    je .Lgcm_p14_gcmw
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_fb_gcmw:
    cmpl %ebx, %edx
    jge .Lenc_last_fb_gcmw
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_fb_gcmw
.Lenc_last_fb_gcmw:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
    movdqu 0(%r15), %xmm10
    pshufb %xmm9, %xmm10
    pxor %xmm8, %xmm10
    movdqa 176+112(%rsp), %xmm11
    movdqa %xmm10, %xmm8
    movdqa %xmm11, %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 16(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 32(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 48(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 64(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 80(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 96(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 112(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
    jmp .Lgcm_adv_gcmw
.Lgcm_p10_gcmw:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 0(%r15), %xmm9
    pshufb %xmm8, %xmm9
    pxor 304(%rsp), %xmm9
    movdqa %xmm9, %xmm8
    movdqa 288(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 16(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 32(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 48(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 64(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 80(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 96(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 112(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
    jmp .Lgcm_adv_gcmw
.Lgcm_p14_gcmw:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 0(%r15), %xmm9
    pshufb %xmm8, %xmm9
    pxor 304(%rsp), %xmm9
    movdqa %xmm9, %xmm8
    movdqa 288(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 16(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 32(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 48(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 64(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 80(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 96(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 112(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
    jmp .Lgcm_adv_gcmw
.Lgcm_aes_only_gcmw:
    cmpl $10, %ebx
    je .Lu10_ao_gcmw
    cmpl $14, %ebx
    je .Lu14_ao_gcmw
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_ao_gcmw:
    cmpl %ebx, %edx
    jge .Lenc_last_ao_gcmw
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_ao_gcmw
.Lenc_last_ao_gcmw:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    jmp .Lenc_done_ao_gcmw
.Lu10_ao_gcmw:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    jmp .Lenc_done_ao_gcmw
.Lu14_ao_gcmw:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
.Lenc_done_ao_gcmw:
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
.Lgcm_adv_gcmw:
    testl %r14d, %r14d
    jz 1f
    movq %rdi, %r15
    jmp 2f
1:
    movq %r11, %r15
2:
    addq $128, %r11
    addq $128, %rdi
    subq $128, %rcx
    cmpq $128, %rcx
    jae .Lgcm_loop_gcmw
.Lgcm_flush_gcmw:
    testq %r15, %r15
    jz .Lgcm_done_gcmw
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
    movdqu 0(%r15), %xmm10
    pshufb %xmm9, %xmm10
    pxor %xmm8, %xmm10
    movdqa 176+112(%rsp), %xmm11
    movdqa %xmm10, %xmm8
    movdqa %xmm11, %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 16(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 32(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 48(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 64(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 80(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 96(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 112(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
.Lgcm_done_gcmw:
    movdqa 0(%rsp), %xmm6
    movdqa 16(%rsp), %xmm7
    movdqa 32(%rsp), %xmm8
    movdqa 48(%rsp), %xmm9
    movdqa 64(%rsp), %xmm10
    movdqa 80(%rsp), %xmm11
    movdqa 96(%rsp), %xmm12
    movdqa 112(%rsp), %xmm13
    movdqa 128(%rsp), %xmm14
    movdqa 144(%rsp), %xmm15
    addq $320, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
#else
.globl cl_aesni_ctr32_xor8
.type cl_aesni_ctr32_xor8, @function
cl_aesni_ctr32_xor8:
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movl %esi, %ebx
    movq %rdi, %rsi
    movq %rdx, %r10
    movq %rcx, %r11
    movq %r8, %rdi
    movq $8, %r12
    cmpq $8, %r12
    jb .Lctr_done_ctr32_xor8
    cmpl $10, %ebx
    je .Lctr_l10_ctr32_xor8
    cmpl $14, %ebx
    je .Lctr_l14_ctr32_xor8
.Lctr_loop_ctr32_xor8:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctr32_xor8:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctr32_xor8
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctr32_xor8
.Lenc_last_c_ctr32_xor8:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctr32_xor8
    jmp .Lctr_done_ctr32_xor8
.Lctr_l10_ctr32_xor8:
.Lctr_loop10_ctr32_xor8:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctr32_xor8
    jmp .Lctr_done_ctr32_xor8
.Lctr_l14_ctr32_xor8:
.Lctr_loop14_ctr32_xor8:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctr32_xor8
.Lctr_done_ctr32_xor8:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    ret
.globl cl_aesni_ctr32_xor_n
.type cl_aesni_ctr32_xor_n, @function
cl_aesni_ctr32_xor_n:
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movl %esi, %ebx
    movq %rdi, %rsi
    movq %rdx, %r10
    movq %rcx, %r11
    movq %r8, %rdi
    movq %r9, %r12
    cmpq $8, %r12
    jb .Lctr_done_ctr32_xor_n
    cmpl $10, %ebx
    je .Lctr_l10_ctr32_xor_n
    cmpl $14, %ebx
    je .Lctr_l14_ctr32_xor_n
.Lctr_loop_ctr32_xor_n:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctr32_xor_n:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctr32_xor_n
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctr32_xor_n
.Lenc_last_c_ctr32_xor_n:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctr32_xor_n
    jmp .Lctr_done_ctr32_xor_n
.Lctr_l10_ctr32_xor_n:
.Lctr_loop10_ctr32_xor_n:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctr32_xor_n
    jmp .Lctr_done_ctr32_xor_n
.Lctr_l14_ctr32_xor_n:
.Lctr_loop14_ctr32_xor_n:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctr32_xor_n
.Lctr_done_ctr32_xor_n:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    ret
.globl cl_aesni_ctr_xor8
.type cl_aesni_ctr_xor8, @function
cl_aesni_ctr_xor8:
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movl %esi, %ebx
    movq %rdi, %rsi
    movq %rdx, %r10
    movq %rcx, %r11
    movq %r8, %rdi
    movq $8, %r12
    cmpq $8, %r12
    jb .Lctr_done_ctr_xor8
    cmpl $10, %ebx
    je .Lctr_l10_ctr_xor8
    cmpl $14, %ebx
    je .Lctr_l14_ctr_xor8
.Lctr_loop_ctr_xor8:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctr_xor8:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctr_xor8
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctr_xor8
.Lenc_last_c_ctr_xor8:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctr_xor8
    jmp .Lctr_done_ctr_xor8
.Lctr_l10_ctr_xor8:
.Lctr_loop10_ctr_xor8:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctr_xor8
    jmp .Lctr_done_ctr_xor8
.Lctr_l14_ctr_xor8:
.Lctr_loop14_ctr_xor8:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctr_xor8
.Lctr_done_ctr_xor8:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    ret
.globl cl_aesni_ctr_xor_n
.type cl_aesni_ctr_xor_n, @function
cl_aesni_ctr_xor_n:
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movl %esi, %ebx
    movq %rdi, %rsi
    movq %rdx, %r10
    movq %rcx, %r11
    movq %r8, %rdi
    movq %r9, %r12
    cmpq $8, %r12
    jb .Lctr_done_ctr_xor_n
    cmpl $10, %ebx
    je .Lctr_l10_ctr_xor_n
    cmpl $14, %ebx
    je .Lctr_l14_ctr_xor_n
.Lctr_loop_ctr_xor_n:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_c_ctr_xor_n:
    cmpl %ebx, %edx
    jge .Lenc_last_c_ctr_xor_n
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_c_ctr_xor_n
.Lenc_last_c_ctr_xor_n:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop_ctr_xor_n
    jmp .Lctr_done_ctr_xor_n
.Lctr_l10_ctr_xor_n:
.Lctr_loop10_ctr_xor_n:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop10_ctr_xor_n
    jmp .Lctr_done_ctr_xor_n
.Lctr_l14_ctr_xor_n:
.Lctr_loop14_ctr_xor_n:
    movdqu (%r10), %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm14
    movdqa %xmm15, %xmm0
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm1
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm2
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm3
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm4
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm5
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm6
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqa %xmm15, %xmm7
    movdqa %xmm15, %xmm9
    pshufb %xmm14, %xmm9
    movq %xmm9, %rax
    addq $1, %rax
    pextrq $1, %xmm9, %rdx
    adcq $0, %rdx
    movq %rax, %xmm9
    pinsrq $1, %rdx, %xmm9
    pshufb %xmm14, %xmm9
    movdqa %xmm9, %xmm15
    movdqu %xmm15, (%r10)
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    addq $128, %r11
    addq $128, %rdi
    subq $8, %r12
    cmpq $8, %r12
    jae .Lctr_loop14_ctr_xor_n
.Lctr_done_ctr_xor_n:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    ret
.globl cl_aesni_gcm_crypt8
.type cl_aesni_gcm_crypt8, @function
cl_aesni_gcm_crypt8:
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $320, %rsp
    movq %rdi, %r15
    cmpq $0, 80(%r15)
    jne 1f
    movq $128, 80(%r15)
1:
    movq 0(%r15), %rsi
    movq 8(%r15), %r11
    movq 16(%r15), %rdi
    movq 24(%r15), %r10
    movq 32(%r15), %r12
    movq 40(%r15), %r13
    movq 48(%r15), %r8
    movq 56(%r15), %r9
    movl 64(%r15), %ebx
    movl 68(%r15), %r14d
    movq 80(%r15), %rcx
    xorq %r15, %r15
    movq 0(%r8), %rax
    movq 0(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 176(%rsp)
    movq 8(%r8), %rax
    movq 8(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 192(%rsp)
    movq 16(%r8), %rax
    movq 16(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 208(%rsp)
    movq 24(%r8), %rax
    movq 24(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 224(%rsp)
    movq 32(%r8), %rax
    movq 32(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 240(%rsp)
    movq 40(%r8), %rax
    movq 40(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 256(%rsp)
    movq 48(%r8), %rax
    movq 48(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 272(%rsp)
    movq 56(%r8), %rax
    movq 56(%r9), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 288(%rsp)
    cmpq $128, %rcx
    jb .Lgcm_flush_gcms
.Lgcm_loop_gcms:
    movdqu (%r10), %xmm15
    pextrd $3, %xmm15, %eax
    bswapl %eax
    movdqa %xmm15, %xmm0
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm0
    movdqa %xmm15, %xmm1
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm1
    movdqa %xmm15, %xmm2
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm2
    movdqa %xmm15, %xmm3
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm3
    movdqa %xmm15, %xmm4
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm4
    movdqa %xmm15, %xmm5
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm5
    movdqa %xmm15, %xmm6
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm6
    movdqa %xmm15, %xmm7
    addl $1, %eax
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm7
    movl %eax, %edx
    bswapl %edx
    pinsrd $3, %edx, %xmm15
    movdqu %xmm15, (%r10)
    testq %r15, %r15
    jz .Lgcm_aes_only_gcms
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    movdqa %xmm8, 304(%rsp)
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
    cmpl $10, %ebx
    je .Lgcm_p10_gcms
    cmpl $14, %ebx
    je .Lgcm_p14_gcms
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_fb_gcms:
    cmpl %ebx, %edx
    jge .Lenc_last_fb_gcms
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_fb_gcms
.Lenc_last_fb_gcms:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
    movdqu 0(%r15), %xmm10
    pshufb %xmm9, %xmm10
    pxor %xmm8, %xmm10
    movdqa 176+112(%rsp), %xmm11
    movdqa %xmm10, %xmm8
    movdqa %xmm11, %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 16(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 32(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 48(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 64(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 80(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 96(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 112(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
    jmp .Lgcm_adv_gcms
.Lgcm_p10_gcms:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 0(%r15), %xmm9
    pshufb %xmm8, %xmm9
    pxor 304(%rsp), %xmm9
    movdqa %xmm9, %xmm8
    movdqa 288(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 16(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 32(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 48(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 64(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 80(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 96(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 112(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
    jmp .Lgcm_adv_gcms
.Lgcm_p14_gcms:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 0(%r15), %xmm9
    pshufb %xmm8, %xmm9
    pxor 304(%rsp), %xmm9
    movdqa %xmm9, %xmm8
    movdqa 288(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 16(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 32(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 48(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 64(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 80(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 96(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm8
    movdqu 112(%r15), %xmm9
    pshufb %xmm8, %xmm9
    movdqa %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
    jmp .Lgcm_adv_gcms
.Lgcm_aes_only_gcms:
    cmpl $10, %ebx
    je .Lu10_ao_gcms
    cmpl $14, %ebx
    je .Lu14_ao_gcms
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_ao_gcms:
    cmpl %ebx, %edx
    jge .Lenc_last_ao_gcms
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_ao_gcms
.Lenc_last_ao_gcms:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    jmp .Lenc_done_ao_gcms
.Lu10_ao_gcms:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    jmp .Lenc_done_ao_gcms
.Lu14_ao_gcms:
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movdqu 16(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 32(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 48(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 64(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 80(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 96(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 112(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 128(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 144(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 160(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 176(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 192(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 208(%rsi), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    movdqu 224(%rsi), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
.Lenc_done_ao_gcms:
    movdqu 0(%r11), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r11), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r11), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r11), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r11), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r11), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r11), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r11), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%rdi)
.Lgcm_adv_gcms:
    testl %r14d, %r14d
    jz 1f
    movq %rdi, %r15
    jmp 2f
1:
    movq %r11, %r15
2:
    addq $128, %r11
    addq $128, %rdi
    subq $128, %rcx
    cmpq $128, %rcx
    jae .Lgcm_loop_gcms
.Lgcm_flush_gcms:
    testq %r15, %r15
    jz .Lgcm_done_gcms
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm8
    pinsrq $1, %rax, %xmm8
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
    movdqu 0(%r15), %xmm10
    pshufb %xmm9, %xmm10
    pxor %xmm8, %xmm10
    movdqa 176+112(%rsp), %xmm11
    movdqa %xmm10, %xmm8
    movdqa %xmm11, %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 16(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 272(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 32(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 256(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 48(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 240(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 64(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 224(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 80(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 208(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 96(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 192(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm9
    movdqu 112(%r15), %xmm8
    pshufb %xmm9, %xmm8
    movdqa 176(%rsp), %xmm9
    movdqa %xmm8, %xmm10
    pclmulqdq $0x00, %xmm9, %xmm10
    movdqa %xmm8, %xmm11
    pclmulqdq $0x11, %xmm9, %xmm11
    movdqa %xmm8, %xmm12
    pshufd $0x4e, %xmm12, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm9, %xmm13
    pshufd $0x4e, %xmm13, %xmm8
    pxor %xmm8, %xmm13
    pclmulqdq $0x00, %xmm13, %xmm12
    pxor %xmm10, %xmm12
    pxor %xmm11, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm14
    pxor %xmm11, %xmm15
    movdqa %xmm14, %xmm10
    movdqa %xmm15, %xmm11
    movdqa %xmm10, %xmm12
    psrld $31, %xmm12
    movdqa %xmm11, %xmm13
    psrld $31, %xmm13
    pslld $1, %xmm10
    pslld $1, %xmm11
    movdqa %xmm12, %xmm8
    pslldq $4, %xmm8
    pslldq $4, %xmm13
    psrldq $12, %xmm12
    por %xmm12, %xmm13
    por %xmm8, %xmm10
    por %xmm13, %xmm11
    movdqa %xmm10, %xmm12
    pslld $31, %xmm12
    movdqa %xmm10, %xmm13
    pslld $30, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm10, %xmm13
    pslld $25, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    psrldq $4, %xmm13
    pslldq $12, %xmm12
    pxor %xmm12, %xmm10
    movdqa %xmm10, %xmm12
    psrld $1, %xmm12
    movdqa %xmm10, %xmm8
    psrld $2, %xmm8
    pxor %xmm8, %xmm12
    movdqa %xmm10, %xmm8
    psrld $7, %xmm8
    pxor %xmm8, %xmm12
    pxor %xmm13, %xmm12
    pxor %xmm12, %xmm10
    pxor %xmm10, %xmm11
    movdqa %xmm11, %xmm8
    movq %xmm8, %rdx
    pextrq $1, %xmm8, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
.Lgcm_done_gcms:
    addq $320, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    ret
#endif
#endif
#endif

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
