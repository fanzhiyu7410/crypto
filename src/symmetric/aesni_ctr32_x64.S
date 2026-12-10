/* cryptolib AES-NI CTR32 8-way xor (self-authored) */
/* void cl_aesni_ctr32_xor8(const uint8_t *rk, int rounds,
 *                          uint8_t counter[16],
 *                          const uint8_t *in, uint8_t *out); */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.arch generic64
.arch .aes
.arch .sse4.1
.text
.p2align 5
#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_aesni_ctr32_xor8
.def cl_aesni_ctr32_xor8; .scl 2; .type 32; .endef
cl_aesni_ctr32_xor8:
    /* rcx=rk edx=rounds r8=counter r9=in 40(rsp)=out */
    pushq %rbx
    pushq %rsi
    pushq %rdi
    subq $160, %rsp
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
    movq 224(%rsp), %rdi
    movq %r8, %r10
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
.Lenc_win:
    cmpl %ebx, %edx
    jge .Lenc_last_win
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
    jmp .Lenc_win
.Lenc_last_win:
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
    /* xor with input and store */
    movdqu 0(%r9), %xmm8
    pxor %xmm8, %xmm0
    movdqu %xmm0, 0(%rdi)
    movdqu 16(%r9), %xmm8
    pxor %xmm8, %xmm1
    movdqu %xmm1, 16(%rdi)
    movdqu 32(%r9), %xmm8
    pxor %xmm8, %xmm2
    movdqu %xmm2, 32(%rdi)
    movdqu 48(%r9), %xmm8
    pxor %xmm8, %xmm3
    movdqu %xmm3, 48(%rdi)
    movdqu 64(%r9), %xmm8
    pxor %xmm8, %xmm4
    movdqu %xmm4, 64(%rdi)
    movdqu 80(%r9), %xmm8
    pxor %xmm8, %xmm5
    movdqu %xmm5, 80(%rdi)
    movdqu 96(%r9), %xmm8
    pxor %xmm8, %xmm6
    movdqu %xmm6, 96(%rdi)
    movdqu 112(%r9), %xmm8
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
    addq $160, %rsp
    popq %rdi
    popq %rsi
    popq %rbx
    ret
#else
.globl cl_aesni_ctr32_xor8
.type cl_aesni_ctr32_xor8, @function
cl_aesni_ctr32_xor8:
    /* rdi=rk esi=rounds rdx=counter rcx=in r8=out */
    pushq %rbx
    movq %rdi, %r10
    movl %esi, %ebx
    movq %rdx, %r11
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
    bswapl %eax
    pinsrd $3, %eax, %xmm15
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
.Lenc_sys:
    cmpl %ebx, %edx
    jge .Lenc_last_sys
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
    jmp .Lenc_sys
.Lenc_last_sys:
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
#endif
#endif
#endif
