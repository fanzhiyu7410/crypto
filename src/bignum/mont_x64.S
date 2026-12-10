/*
 * cryptolib 256-bit Montgomery 乘：4×uint64 CIOS + MULX/ADX（self-authored）
 *
 * void cl_mont_mul256_adx(uint64_t r[4], const uint64_t a[4],
 *                         const uint64_t b[4], const uint64_t m[4],
 *                         uint64_t n0);
 *
 * Win64: rcx=r rdx=a r8=b r9=m [rsp+40]=n0
 * SysV:  rdi=r rsi=a rdx=b rcx=m r8=n0
 *
 * ADX 列累加模式（每肢）:
 *   mulx a[i] → (lo,hi)
 *   adcx lo → t[i]     （CF 链）
 *   adox hi → t[i+1]   （OF 链）
 */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.arch generic64
.arch .bmi2
.arch .adx
.text
.p2align 5

#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_mont_mul256_adx
.def cl_mont_mul256_adx; .scl 2; .type 32; .endef
cl_mont_mul256_adx:
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $0x60, %rsp
    movq %rcx, 0x30(%rsp)
    movq %rdx, 0x38(%rsp)
    movq %r8, 0x40(%rsp)
    movq %r9, 0x48(%rsp)
    movq 0xC8(%rsp), %rax
    movq %rax, 0x50(%rsp)
#else
.globl cl_mont_mul256_adx
.type cl_mont_mul256_adx, @function
cl_mont_mul256_adx:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $0x60, %rsp
    movq %rdi, 0x30(%rsp)
    movq %rsi, 0x38(%rsp)
    movq %rdx, 0x40(%rsp)
    movq %rcx, 0x48(%rsp)
    movq %r8, 0x50(%rsp)
#endif

    xorq %rax, %rax
    movq %rax, 0x00(%rsp)
    movq %rax, 0x08(%rsp)
    movq %rax, 0x10(%rsp)
    movq %rax, 0x18(%rsp)
    movq %rax, 0x20(%rsp)

    xorl %ebp, %ebp
.Louter:
    movq 0x40(%rsp), %rax
    movq (%rax,%rbp,8), %rdx      /* bi */
    movq 0x38(%rsp), %rsi          /* ap */

    movq 0x00(%rsp), %r8
    movq 0x08(%rsp), %r9
    movq 0x10(%rsp), %r10
    movq 0x18(%rsp), %r11
    movq 0x20(%rsp), %r12

    xorl %r15d, %r15d              /* CF=OF=0 */

    /* t += a * bi */
    mulxq 0(%rsi), %rax, %rbx
    adcxq %rax, %r8
    adoxq %rbx, %r9

    mulxq 8(%rsi), %rax, %rbx
    adcxq %rax, %r9
    adoxq %rbx, %r10

    mulxq 16(%rsi), %rax, %rbx
    adcxq %rax, %r10
    adoxq %rbx, %r11

    mulxq 24(%rsi), %rax, %rbx
    adcxq %rax, %r11
    adoxq %rbx, %r12

    /* 收 CF/OF 到 t4：adcx/adox 后再 adc 合并 */
    adcxq %r15, %r12
    adoxq %r15, %r15
    adcq %r15, %r12

    /* u = t0 * n0 */
    movq 0x50(%rsp), %rax
    imulq %r8, %rax
    movq %rax, %rdx
    movq 0x48(%rsp), %rsi          /* mp */
    xorl %r15d, %r15d

    /* t += u * m */
    mulxq 0(%rsi), %rax, %rbx
    adcxq %rax, %r8
    adoxq %rbx, %r9

    mulxq 8(%rsi), %rax, %rbx
    adcxq %rax, %r9
    adoxq %rbx, %r10

    mulxq 16(%rsi), %rax, %rbx
    adcxq %rax, %r10
    adoxq %rbx, %r11

    mulxq 24(%rsi), %rax, %rbx
    adcxq %rax, %r11
    adoxq %rbx, %r12

    adcxq %r15, %r12
    adoxq %r15, %r15
    /* 右移：新 t3=r12，新 t4 = CF+OF */
    movq %r9, 0x00(%rsp)
    movq %r10, 0x08(%rsp)
    movq %r11, 0x10(%rsp)
    movq %r12, 0x18(%rsp)
    movq %r15, %rax
    adcq $0, %rax
    movq %rax, 0x20(%rsp)

    incl %ebp
    cmpl $4, %ebp
    jb .Louter

    movq 0x48(%rsp), %rsi
    movq 0x00(%rsp), %r8
    movq 0x08(%rsp), %r9
    movq 0x10(%rsp), %r10
    movq 0x18(%rsp), %r11
    movq 0x20(%rsp), %r12         /* t4：非 0 则必减 */
    movq 0x30(%rsp), %rdi
    testq %r12, %r12
    jnz .Lforce_sub
    movq %r8, %rax
    subq 0(%rsi), %rax
    movq %r9, %rbx
    sbbq 8(%rsi), %rbx
    movq %r10, %rcx
    sbbq 16(%rsi), %rcx
    movq %r11, %rdx
    sbbq 24(%rsi), %rdx
    jc .Lstore_raw                 /* CF=1 → T < m */
    jmp .Lstore_diff
.Lforce_sub:
    movq %r8, %rax
    subq 0(%rsi), %rax
    movq %r9, %rbx
    sbbq 8(%rsi), %rbx
    movq %r10, %rcx
    sbbq 16(%rsi), %rcx
    movq %r11, %rdx
    sbbq 24(%rsi), %rdx
.Lstore_diff:
    movq %rax, 0(%rdi)
    movq %rbx, 8(%rdi)
    movq %rcx, 16(%rdi)
    movq %rdx, 24(%rdi)
    jmp .Lret
.Lstore_raw:
    movq %r8, 0(%rdi)
    movq %r9, 8(%rdi)
    movq %r10, 16(%rdi)
    movq %r11, 24(%rdi)

.Lret:
#if defined(_WIN64) || defined(__CYGWIN__)
    addq $0x60, %rsp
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
    addq $0x60, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    ret
#endif


#endif /* GNU|Clang */
#endif /* x86_64 */
