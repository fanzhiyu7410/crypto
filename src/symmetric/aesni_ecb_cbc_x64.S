/* cryptolib AES-NI ECB8 / CBC (self-authored) */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.arch generic64
.arch .aes
.text
.p2align 5
#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_aesni_ecb_encrypt8
.def cl_aesni_ecb_encrypt8; .scl 2; .type 32; .endef
cl_aesni_ecb_encrypt8:
    /* rcx=rk edx=rounds r8=in r9=out */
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
    movq %r9, %rdi
    movdqu 0(%r10), %xmm0
    movdqu 16(%r10), %xmm1
    movdqu 32(%r10), %xmm2
    movdqu 48(%r10), %xmm3
    movdqu 64(%r10), %xmm4
    movdqu 80(%r10), %xmm5
    movdqu 96(%r10), %xmm6
    movdqu 112(%r10), %xmm7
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
.Lenc_ecbew:
    cmpl %ebx, %edx
    jge .Lenc_last_ecbew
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
    jmp .Lenc_ecbew
.Lenc_last_ecbew:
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
    movdqu %xmm0, 0(%rdi)
    movdqu %xmm1, 16(%rdi)
    movdqu %xmm2, 32(%rdi)
    movdqu %xmm3, 48(%rdi)
    movdqu %xmm4, 64(%rdi)
    movdqu %xmm5, 80(%rdi)
    movdqu %xmm6, 96(%rdi)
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
.globl cl_aesni_ecb_decrypt8
.def cl_aesni_ecb_decrypt8; .scl 2; .type 32; .endef
cl_aesni_ecb_decrypt8:
    /* rcx=rk_dec edx=rounds r8=in r9=out */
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
    movq %r9, %rdi
    movdqu 0(%r10), %xmm0
    movdqu 16(%r10), %xmm1
    movdqu 32(%r10), %xmm2
    movdqu 48(%r10), %xmm3
    movdqu 64(%r10), %xmm4
    movdqu 80(%r10), %xmm5
    movdqu 96(%r10), %xmm6
    movdqu 112(%r10), %xmm7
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
.Ldec_ecbdw:
    cmpl %ebx, %edx
    jge .Ldec_last_ecbdw
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesdec %xmm8, %xmm0
    aesdec %xmm8, %xmm1
    aesdec %xmm8, %xmm2
    aesdec %xmm8, %xmm3
    aesdec %xmm8, %xmm4
    aesdec %xmm8, %xmm5
    aesdec %xmm8, %xmm6
    aesdec %xmm8, %xmm7
    addl $1, %edx
    jmp .Ldec_ecbdw
.Ldec_last_ecbdw:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesdeclast %xmm8, %xmm0
    aesdeclast %xmm8, %xmm1
    aesdeclast %xmm8, %xmm2
    aesdeclast %xmm8, %xmm3
    aesdeclast %xmm8, %xmm4
    aesdeclast %xmm8, %xmm5
    aesdeclast %xmm8, %xmm6
    aesdeclast %xmm8, %xmm7
    movdqu %xmm0, 0(%rdi)
    movdqu %xmm1, 16(%rdi)
    movdqu %xmm2, 32(%rdi)
    movdqu %xmm3, 48(%rdi)
    movdqu %xmm4, 64(%rdi)
    movdqu %xmm5, 80(%rdi)
    movdqu %xmm6, 96(%rdi)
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
.globl cl_aesni_cbc_encrypt
.def cl_aesni_cbc_encrypt; .scl 2; .type 32; .endef
cl_aesni_cbc_encrypt:
    /* rcx=rk edx=rounds r8=iv r9=in stack=out,nblocks */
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
    movq %r8, %r12
    movq %r9, %r10
    movq 272(%rsp), %rdi
    movq 280(%rsp), %r11
    testq %r11, %r11
    jz .Lcbc_enc_done_cbcw
    movdqu (%r12), %xmm0
.Lcbc_enc_loop_cbcw:
    movdqu (%r10), %xmm1
    pxor %xmm0, %xmm1
    movdqu (%rsi), %xmm8
    pxor %xmm8, %xmm1
    movl $1, %edx
.Lcbc_enc_r_cbcw:
    cmpl %ebx, %edx
    jge .Lcbc_enc_last_cbcw
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenc %xmm8, %xmm1
    addl $1, %edx
    jmp .Lcbc_enc_r_cbcw
.Lcbc_enc_last_cbcw:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesenclast %xmm8, %xmm1
    movdqu %xmm1, (%rdi)
    movdqa %xmm1, %xmm0
    addq $16, %r10
    addq $16, %rdi
    subq $1, %r11
    jnz .Lcbc_enc_loop_cbcw
    movdqu %xmm0, (%r12)
.Lcbc_enc_done_cbcw:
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
.globl cl_aesni_cbc_decrypt8
.def cl_aesni_cbc_decrypt8; .scl 2; .type 32; .endef
cl_aesni_cbc_decrypt8:
    /* rcx=rk_dec edx=rounds r8=iv r9=in stack=out */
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
    movq %r8, %r12
    movq %r9, %r10
    movq 272(%rsp), %rdi
    subq $128, %rsp
    movdqu 0(%r10), %xmm0
    movdqu %xmm0, 0(%rsp)
    movdqu 16(%r10), %xmm1
    movdqu %xmm1, 16(%rsp)
    movdqu 32(%r10), %xmm2
    movdqu %xmm2, 32(%rsp)
    movdqu 48(%r10), %xmm3
    movdqu %xmm3, 48(%rsp)
    movdqu 64(%r10), %xmm4
    movdqu %xmm4, 64(%rsp)
    movdqu 80(%r10), %xmm5
    movdqu %xmm5, 80(%rsp)
    movdqu 96(%r10), %xmm6
    movdqu %xmm6, 96(%rsp)
    movdqu 112(%r10), %xmm7
    movdqu %xmm7, 112(%rsp)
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
.Ldec_cbcdw:
    cmpl %ebx, %edx
    jge .Ldec_last_cbcdw
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesdec %xmm8, %xmm0
    aesdec %xmm8, %xmm1
    aesdec %xmm8, %xmm2
    aesdec %xmm8, %xmm3
    aesdec %xmm8, %xmm4
    aesdec %xmm8, %xmm5
    aesdec %xmm8, %xmm6
    aesdec %xmm8, %xmm7
    addl $1, %edx
    jmp .Ldec_cbcdw
.Ldec_last_cbcdw:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%rsi,%rax), %xmm8
    aesdeclast %xmm8, %xmm0
    aesdeclast %xmm8, %xmm1
    aesdeclast %xmm8, %xmm2
    aesdeclast %xmm8, %xmm3
    aesdeclast %xmm8, %xmm4
    aesdeclast %xmm8, %xmm5
    aesdeclast %xmm8, %xmm6
    aesdeclast %xmm8, %xmm7
    movdqu (%r12), %xmm8
    pxor %xmm8, %xmm0
    movdqu 0(%rsp), %xmm8
    pxor %xmm8, %xmm1
    movdqu 16(%rsp), %xmm8
    pxor %xmm8, %xmm2
    movdqu 32(%rsp), %xmm8
    pxor %xmm8, %xmm3
    movdqu 48(%rsp), %xmm8
    pxor %xmm8, %xmm4
    movdqu 64(%rsp), %xmm8
    pxor %xmm8, %xmm5
    movdqu 80(%rsp), %xmm8
    pxor %xmm8, %xmm6
    movdqu 96(%rsp), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm0, 0(%rdi)
    movdqu %xmm1, 16(%rdi)
    movdqu %xmm2, 32(%rdi)
    movdqu %xmm3, 48(%rdi)
    movdqu %xmm4, 64(%rdi)
    movdqu %xmm5, 80(%rdi)
    movdqu %xmm6, 96(%rdi)
    movdqu %xmm7, 112(%rdi)
    movdqu 112(%rsp), %xmm8
    movdqu %xmm8, (%r12)
    addq $128, %rsp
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
.globl cl_aesni_ecb_encrypt8
.type cl_aesni_ecb_encrypt8, @function
cl_aesni_ecb_encrypt8:
    /* rdi=rk esi=rounds rdx=in rcx=out */
    pushq %rbx
    movl %esi, %ebx
    movq %rdi, %r10
    movdqu 0(%rdx), %xmm0
    movdqu 16(%rdx), %xmm1
    movdqu 32(%rdx), %xmm2
    movdqu 48(%rdx), %xmm3
    movdqu 64(%rdx), %xmm4
    movdqu 80(%rdx), %xmm5
    movdqu 96(%rdx), %xmm6
    movdqu 112(%rdx), %xmm7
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
.Lenc_ecbes:
    cmpl %ebx, %edx
    jge .Lenc_last_ecbes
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
    jmp .Lenc_ecbes
.Lenc_last_ecbes:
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
    movdqu %xmm0, 0(%rcx)
    movdqu %xmm1, 16(%rcx)
    movdqu %xmm2, 32(%rcx)
    movdqu %xmm3, 48(%rcx)
    movdqu %xmm4, 64(%rcx)
    movdqu %xmm5, 80(%rcx)
    movdqu %xmm6, 96(%rcx)
    movdqu %xmm7, 112(%rcx)
    popq %rbx
    ret
.globl cl_aesni_ecb_decrypt8
.type cl_aesni_ecb_decrypt8, @function
cl_aesni_ecb_decrypt8:
    pushq %rbx
    movl %esi, %ebx
    movq %rdi, %r10
    movdqu 0(%rdx), %xmm0
    movdqu 16(%rdx), %xmm1
    movdqu 32(%rdx), %xmm2
    movdqu 48(%rdx), %xmm3
    movdqu 64(%rdx), %xmm4
    movdqu 80(%rdx), %xmm5
    movdqu 96(%rdx), %xmm6
    movdqu 112(%rdx), %xmm7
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
.Ldec_ecbds:
    cmpl %ebx, %edx
    jge .Ldec_last_ecbds
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesdec %xmm8, %xmm0
    aesdec %xmm8, %xmm1
    aesdec %xmm8, %xmm2
    aesdec %xmm8, %xmm3
    aesdec %xmm8, %xmm4
    aesdec %xmm8, %xmm5
    aesdec %xmm8, %xmm6
    aesdec %xmm8, %xmm7
    addl $1, %edx
    jmp .Ldec_ecbds
.Ldec_last_ecbds:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesdeclast %xmm8, %xmm0
    aesdeclast %xmm8, %xmm1
    aesdeclast %xmm8, %xmm2
    aesdeclast %xmm8, %xmm3
    aesdeclast %xmm8, %xmm4
    aesdeclast %xmm8, %xmm5
    aesdeclast %xmm8, %xmm6
    aesdeclast %xmm8, %xmm7
    movdqu %xmm0, 0(%rcx)
    movdqu %xmm1, 16(%rcx)
    movdqu %xmm2, 32(%rcx)
    movdqu %xmm3, 48(%rcx)
    movdqu %xmm4, 64(%rcx)
    movdqu %xmm5, 80(%rcx)
    movdqu %xmm6, 96(%rcx)
    movdqu %xmm7, 112(%rcx)
    popq %rbx
    ret
.globl cl_aesni_cbc_encrypt
.type cl_aesni_cbc_encrypt, @function
cl_aesni_cbc_encrypt:
    /* rdi=rk esi=rounds rdx=iv rcx=in r8=out r9=nblocks */
    pushq %rbx
    pushq %r12
    movl %esi, %ebx
    movq %rdi, %r10
    movq %rdx, %r12
    movq %rcx, %r11
    movq %r8, %rcx
    movq %r9, %r8
    testq %r8, %r8
    jz .Lcbc_enc_done_cbcs
    movdqu (%r12), %xmm0
.Lcbc_enc_loop_cbcs:
    movdqu (%r11), %xmm1
    pxor %xmm0, %xmm1
    movdqu (%r10), %xmm8
    pxor %xmm8, %xmm1
    movl $1, %edx
.Lcbc_enc_r_cbcs:
    cmpl %ebx, %edx
    jge .Lcbc_enc_last_cbcs
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenc %xmm8, %xmm1
    addl $1, %edx
    jmp .Lcbc_enc_r_cbcs
.Lcbc_enc_last_cbcs:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesenclast %xmm8, %xmm1
    movdqu %xmm1, (%rcx)
    movdqa %xmm1, %xmm0
    addq $16, %r11
    addq $16, %rcx
    subq $1, %r8
    jnz .Lcbc_enc_loop_cbcs
    movdqu %xmm0, (%r12)
.Lcbc_enc_done_cbcs:
    popq %r12
    popq %rbx
    ret
.globl cl_aesni_cbc_decrypt8
.type cl_aesni_cbc_decrypt8, @function
cl_aesni_cbc_decrypt8:
    /* rdi=rk_dec esi=rounds rdx=iv rcx=in r8=out */
    pushq %rbx
    pushq %r12
    movl %esi, %ebx
    movq %rdi, %r10
    movq %rdx, %r12
    movq %rcx, %r11
    movq %r8, %rcx
    subq $128, %rsp
    movdqu 0(%r11), %xmm0
    movdqu %xmm0, 0(%rsp)
    movdqu 16(%r11), %xmm1
    movdqu %xmm1, 16(%rsp)
    movdqu 32(%r11), %xmm2
    movdqu %xmm2, 32(%rsp)
    movdqu 48(%r11), %xmm3
    movdqu %xmm3, 48(%rsp)
    movdqu 64(%r11), %xmm4
    movdqu %xmm4, 64(%rsp)
    movdqu 80(%r11), %xmm5
    movdqu %xmm5, 80(%rsp)
    movdqu 96(%r11), %xmm6
    movdqu %xmm6, 96(%rsp)
    movdqu 112(%r11), %xmm7
    movdqu %xmm7, 112(%rsp)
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
.Ldec_cbcds:
    cmpl %ebx, %edx
    jge .Ldec_last_cbcds
    movslq %edx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesdec %xmm8, %xmm0
    aesdec %xmm8, %xmm1
    aesdec %xmm8, %xmm2
    aesdec %xmm8, %xmm3
    aesdec %xmm8, %xmm4
    aesdec %xmm8, %xmm5
    aesdec %xmm8, %xmm6
    aesdec %xmm8, %xmm7
    addl $1, %edx
    jmp .Ldec_cbcds
.Ldec_last_cbcds:
    movslq %ebx, %rax
    shlq $4, %rax
    movdqu (%r10,%rax), %xmm8
    aesdeclast %xmm8, %xmm0
    aesdeclast %xmm8, %xmm1
    aesdeclast %xmm8, %xmm2
    aesdeclast %xmm8, %xmm3
    aesdeclast %xmm8, %xmm4
    aesdeclast %xmm8, %xmm5
    aesdeclast %xmm8, %xmm6
    aesdeclast %xmm8, %xmm7
    movdqu (%r12), %xmm8
    pxor %xmm8, %xmm0
    movdqu 0(%rsp), %xmm8
    pxor %xmm8, %xmm1
    movdqu 16(%rsp), %xmm8
    pxor %xmm8, %xmm2
    movdqu 32(%rsp), %xmm8
    pxor %xmm8, %xmm3
    movdqu 48(%rsp), %xmm8
    pxor %xmm8, %xmm4
    movdqu 64(%rsp), %xmm8
    pxor %xmm8, %xmm5
    movdqu 80(%rsp), %xmm8
    pxor %xmm8, %xmm6
    movdqu 96(%rsp), %xmm8
    pxor %xmm8, %xmm7
    movdqu %xmm0, 0(%rcx)
    movdqu %xmm1, 16(%rcx)
    movdqu %xmm2, 32(%rcx)
    movdqu %xmm3, 48(%rcx)
    movdqu %xmm4, 64(%rcx)
    movdqu %xmm5, 80(%rcx)
    movdqu %xmm6, 96(%rcx)
    movdqu %xmm7, 112(%rcx)
    movdqu 112(%rsp), %xmm8
    movdqu %xmm8, (%r12)
    addq $128, %rsp
    popq %r12
    popq %rbx
    ret
#endif
#endif
#endif
