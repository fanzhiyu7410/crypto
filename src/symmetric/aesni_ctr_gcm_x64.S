/* cryptolib AES-NI CTR32 / CTR / GCM crypt8 (self-authored) */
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
    /* rcx=rk edx=rounds r8=ctr r9=in stack=out */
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
.Lenc_ctr32w:
    cmpl %ebx, %edx
    jge .Lenc_last_ctr32w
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
    jmp .Lenc_ctr32w
.Lenc_last_ctr32w:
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
    /* rcx=rk edx=rounds r8=ctr r9=in stack=out */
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
.Lenc_ctrw:
    cmpl %ebx, %edx
    jge .Lenc_last_ctrw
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
    jmp .Lenc_ctrw
.Lenc_last_ctrw:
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
    /* rcx=ClAesGcmBlk8* */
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
    movq %rcx, %r15
    movq 0(%r15), %rsi
    movl 64(%r15), %ebx
    movq 8(%r15), %r11
    movq 16(%r15), %rdi
    movq 24(%r15), %r10
    movq 32(%r15), %r12
    movq 40(%r15), %r13
    movq 48(%r15), %r8
    movq 56(%r15), %r9
    movl 68(%r15), %r14d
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
.Lenc_gcmw:
    cmpl %ebx, %edx
    jge .Lenc_last_gcmw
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
    jmp .Lenc_gcmw
.Lenc_last_gcmw:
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
    testl %r14d, %r14d
    jz 1f
    movq %rdi, %r11
    jmp 2f
1:
    movq 8(%r15), %r11
2:
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm0
    pinsrq $1, %rax, %xmm0
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm15
    pxor %xmm1, %xmm1
    pxor %xmm2, %xmm2
    movdqu 0(%r11), %xmm3
    pshufb %xmm15, %xmm3
    pxor %xmm0, %xmm3
    movq 56(%r8), %rax
    movq 56(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 16(%r11), %xmm3
    pshufb %xmm15, %xmm3
    movq 48(%r8), %rax
    movq 48(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 32(%r11), %xmm3
    pshufb %xmm15, %xmm3
    movq 40(%r8), %rax
    movq 40(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 48(%r11), %xmm3
    pshufb %xmm15, %xmm3
    movq 32(%r8), %rax
    movq 32(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 64(%r11), %xmm3
    pshufb %xmm15, %xmm3
    movq 24(%r8), %rax
    movq 24(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 80(%r11), %xmm3
    pshufb %xmm15, %xmm3
    movq 16(%r8), %rax
    movq 16(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 96(%r11), %xmm3
    pshufb %xmm15, %xmm3
    movq 8(%r8), %rax
    movq 8(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 112(%r11), %xmm3
    pshufb %xmm15, %xmm3
    movq 0(%r8), %rax
    movq 0(%r9), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqa %xmm1, %xmm10
    movdqa %xmm2, %xmm11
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
    movdqa %xmm11, %xmm0
    movq %xmm0, %rdx
    pextrq $1, %xmm0, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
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
#else
.globl cl_aesni_ctr32_xor8
.type cl_aesni_ctr32_xor8, @function
cl_aesni_ctr32_xor8:
    /* rdi=rk esi=rounds rdx=ctr rcx=in r8=out */
    pushq %rbx
    movq %rdi, %r10
    movl %esi, %ebx
    movq %rdx, %r11
    /* rcx=in r8=out */
    movdqu (%r11), %xmm15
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
    movdqu %xmm15, (%r11)
    movdqu (%r10), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_ctr32s:
    cmpl %ebx, %edx
    jge .Lenc_last_ctr32s
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_ctr32s
.Lenc_last_ctr32s:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%rcx), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%r8)
    movdqu 16(%rcx), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%r8)
    movdqu 32(%rcx), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%r8)
    movdqu 48(%rcx), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%r8)
    movdqu 64(%rcx), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%r8)
    movdqu 80(%rcx), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%r8)
    movdqu 96(%rcx), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%r8)
    movdqu 112(%rcx), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%r8)
    popq %rbx
    ret
.globl cl_aesni_ctr_xor8
.type cl_aesni_ctr_xor8, @function
cl_aesni_ctr_xor8:
    pushq %rbx
    movq %rdi, %r10
    movl %esi, %ebx
    movq %rdx, %r11
    movdqu (%r11), %xmm15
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
    movdqu %xmm15, (%r11)
    movdqu (%r10), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_ctrs:
    cmpl %ebx, %edx
    jge .Lenc_last_ctrs
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_ctrs
.Lenc_last_ctrs:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%rcx), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%r8)
    movdqu 16(%rcx), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%r8)
    movdqu 32(%rcx), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%r8)
    movdqu 48(%rcx), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%r8)
    movdqu 64(%rcx), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%r8)
    movdqu 80(%rcx), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%r8)
    movdqu 96(%rcx), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%r8)
    movdqu 112(%rcx), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%r8)
    popq %rbx
    ret
.globl cl_aesni_gcm_crypt8
.type cl_aesni_gcm_crypt8, @function
cl_aesni_gcm_crypt8:
    /* rdi=ClAesGcmBlk8* */
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rdi, %r15
    movq 0(%r15), %r10
    movl 64(%r15), %ebx
    movq 8(%r15), %rcx
    movq 16(%r15), %r8
    movq 24(%r15), %r11
    movq 32(%r15), %r12
    movq 40(%r15), %r13
    movq 48(%r15), %rsi
    movq 56(%r15), %rdi
    movl 68(%r15), %r14d
    movdqu (%r11), %xmm15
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
    movdqu %xmm15, (%r11)
    movdqu (%r10), %xmm8
    pxor %xmm8, %xmm0
    pxor %xmm8, %xmm1
    pxor %xmm8, %xmm2
    pxor %xmm8, %xmm3
    pxor %xmm8, %xmm4
    pxor %xmm8, %xmm5
    pxor %xmm8, %xmm6
    pxor %xmm8, %xmm7
    movl $1, %edx
.Lenc_gcms:
    cmpl %ebx, %edx
    jge .Lenc_last_gcms
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenc %xmm8, %xmm0
    aesenc %xmm8, %xmm1
    aesenc %xmm8, %xmm2
    aesenc %xmm8, %xmm3
    aesenc %xmm8, %xmm4
    aesenc %xmm8, %xmm5
    aesenc %xmm8, %xmm6
    aesenc %xmm8, %xmm7
    addl $1, %edx
    jmp .Lenc_gcms
.Lenc_last_gcms:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenclast %xmm8, %xmm0
    aesenclast %xmm8, %xmm1
    aesenclast %xmm8, %xmm2
    aesenclast %xmm8, %xmm3
    aesenclast %xmm8, %xmm4
    aesenclast %xmm8, %xmm5
    aesenclast %xmm8, %xmm6
    aesenclast %xmm8, %xmm7
    movdqu 0(%rcx), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%r8)
    movdqu 16(%rcx), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%r8)
    movdqu 32(%rcx), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%r8)
    movdqu 48(%rcx), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%r8)
    movdqu 64(%rcx), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%r8)
    movdqu 80(%rcx), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%r8)
    movdqu 96(%rcx), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%r8)
    movdqu 112(%rcx), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm7, 112(%r8)
    testl %r14d, %r14d
    jz 1f
    movq %r8, %rcx
    jmp 2f
1:
    movq 8(%r15), %rcx
2:
    movq (%r12), %rax
    movq (%r13), %rdx
    movq %rdx, %xmm0
    pinsrq $1, %rax, %xmm0
    leaq AESNI_BSWAP(%rip), %rax
    movdqa (%rax), %xmm15
    pxor %xmm1, %xmm1
    pxor %xmm2, %xmm2
    movdqu 0(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    pxor %xmm0, %xmm3
    movq 56(%rsi), %rax
    movq 56(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 16(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    movq 48(%rsi), %rax
    movq 48(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 32(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    movq 40(%rsi), %rax
    movq 40(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 48(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    movq 32(%rsi), %rax
    movq 32(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 64(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    movq 24(%rsi), %rax
    movq 24(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 80(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    movq 16(%rsi), %rax
    movq 16(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 96(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    movq 8(%rsi), %rax
    movq 8(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqu 112(%rcx), %xmm3
    pshufb %xmm15, %xmm3
    movq 0(%rsi), %rax
    movq 0(%rdi), %rdx
    movq %rdx, %xmm4
    pinsrq $1, %rax, %xmm4
    movdqa %xmm3, %xmm10
    pclmulqdq $0x00, %xmm4, %xmm10
    movdqa %xmm3, %xmm11
    pclmulqdq $0x11, %xmm4, %xmm11
    movdqa %xmm3, %xmm12
    pclmulqdq $0x10, %xmm4, %xmm12
    movdqa %xmm3, %xmm13
    pclmulqdq $0x01, %xmm4, %xmm13
    pxor %xmm13, %xmm12
    movdqa %xmm12, %xmm13
    pslldq $8, %xmm13
    psrldq $8, %xmm12
    pxor %xmm13, %xmm10
    pxor %xmm12, %xmm11
    pxor %xmm10, %xmm1
    pxor %xmm11, %xmm2
    movdqa %xmm1, %xmm10
    movdqa %xmm2, %xmm11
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
    movdqa %xmm11, %xmm0
    movq %xmm0, %rdx
    pextrq $1, %xmm0, %rax
    movq %rax, (%r12)
    movq %rdx, (%r13)
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    ret
#endif
#endif
#endif
