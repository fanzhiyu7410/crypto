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

    xorq %r8, %r8
    xorq %r9, %r9
    xorq %r10, %r10
    xorq %r11, %r11
    xorq %r12, %r12

    /* 四轮 CIOS。T0..T4 在 r8..r12 中轮转，轮间无拷贝。
     * 宏参数依次为当前 t0,t1,t2,t3,t4；结束后 t0 槽复用为新 t4。 */
.macro MONT256_ROUND t0, t1, t2, t3, t4
    movq 0x40(%rsp), %rax
    movq (%rax,%rbp,8), %rdx      /* bi；rbp 同时是轮次索引 */
    addq $1, %rbp
    movq 0x38(%rsp), %rsi          /* ap */

    xorl %r15d, %r15d              /* CF=OF=0 */
    mulxq 0(%rsi), %rax, %rbx
    adcxq %rax, \t0
    adoxq %rbx, \t1
    mulxq 8(%rsi), %rax, %rbx
    adcxq %rax, \t1
    adoxq %rbx, \t2
    mulxq 16(%rsi), %rax, %rbx
    adcxq %rax, \t2
    adoxq %rbx, \t3
    mulxq 24(%rsi), %rax, %rbx
    adcxq %rax, \t3
    adoxq %rbx, \t4
    adcxq %r15, \t4
    adoxq %r15, %r15
    adcq %r15, \t4

    movq 0x50(%rsp), %rax
    imulq \t0, %rax
    movq %rax, %rdx
    movq 0x48(%rsp), %rsi
    xorl %r15d, %r15d

    mulxq 0(%rsi), %rax, %rbx
    adcxq %rax, \t0
    adoxq %rbx, \t1
    mulxq 8(%rsi), %rax, %rbx
    adcxq %rax, \t1
    adoxq %rbx, \t2
    mulxq 16(%rsi), %rax, %rbx
    adcxq %rax, \t2
    adoxq %rbx, \t3
    mulxq 24(%rsi), %rax, %rbx
    adcxq %rax, \t3
    adoxq %rbx, \t4
    adcxq %r15, \t4
    adoxq %r15, %r15
    movq %r15, %rax
    adcq $0, %rax
    movq %rax, \t0                /* 新 t4；新 t0..t3 = 旧 t1..t4 */
.endm

    xorl %ebp, %ebp
    MONT256_ROUND %r8, %r9, %r10, %r11, %r12
    MONT256_ROUND %r9, %r10, %r11, %r12, %r8
    MONT256_ROUND %r10, %r11, %r12, %r8, %r9
    MONT256_ROUND %r11, %r12, %r8, %r9, %r10

    movq 0x48(%rsp), %rsi
    movq 0x30(%rsp), %rdi
    testq %r11, %r11
    jnz .Lforce_sub
    movq %r12, %rax
    subq 0(%rsi), %rax
    movq %r8, %rbx
    sbbq 8(%rsi), %rbx
    movq %r9, %rcx
    sbbq 16(%rsi), %rcx
    movq %r10, %rdx
    sbbq 24(%rsi), %rdx
    jc .Lstore_raw                 /* CF=1 → T < m */
    jmp .Lstore_diff
.Lforce_sub:
    movq %r12, %rax
    subq 0(%rsi), %rax
    movq %r8, %rbx
    sbbq 8(%rsi), %rbx
    movq %r9, %rcx
    sbbq 16(%rsi), %rcx
    movq %r10, %rdx
    sbbq 24(%rsi), %rdx
.Lstore_diff:
    movq %rax, 0(%rdi)
    movq %rbx, 8(%rdi)
    movq %rcx, 16(%rdi)
    movq %rdx, 24(%rdi)
    jmp .Lret
.Lstore_raw:
    movq %r12, 0(%rdi)
    movq %r8, 8(%rdi)
    movq %r9, 16(%rdi)
    movq %r10, 24(%rdi)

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

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
