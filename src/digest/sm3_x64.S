/* cryptolib SM3 x86-64 BMI2：双块循环 + 轮内扩展 + ANDN（自研） */
/* void cl_sm3_blocks_asm(uint32_t state[8], const uint8_t *data, size_t n); */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.arch generic64
.arch .bmi
.arch .bmi2
.text
.p2align 5
#if defined(_WIN64) || defined(__CYGWIN__)
.globl cl_sm3_blocks_asm
.def cl_sm3_blocks_asm; .scl 2; .type 32; .endef
cl_sm3_blocks_asm:
    pushq %rbx
    pushq %rbp
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $608, %rsp
    movq %rcx, 576(%rsp)
    movq %rdx, 584(%rsp)
    movq %r8, 592(%rsp)
#else
.globl cl_sm3_blocks_asm
.type cl_sm3_blocks_asm, @function
cl_sm3_blocks_asm:
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    pushq %rsi
    pushq %rdi
    subq $608, %rsp
    movq %rdi, 576(%rsp)
    movq %rsi, 584(%rsp)
    movq %rdx, 592(%rsp)
#endif
    cmpq $0, 592(%rsp)
    je .Lsm3_done
    movq 576(%rsp), %r8
    movl 0(%r8), %r12d
    movl 4(%r8), %r13d
    movl 8(%r8), %r14d
    movl 12(%r8), %r15d
    movl 16(%r8), %ebx
    movl 20(%r8), %ebp
    movl 24(%r8), %esi
    movl 28(%r8), %edi
    cmpq $2, 592(%rsp)
    jb .Lsm3_one
.p2align 4
.Lsm3_pair:
    movq 584(%rsp), %r8
    prefetcht0 128(%r8)
    prefetcht0 256(%r8)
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
    movl 64(%r8), %eax
    bswapl %eax
    movl %eax, 272(%rsp)
    movl 68(%r8), %eax
    bswapl %eax
    movl %eax, 276(%rsp)
    movl 72(%r8), %eax
    bswapl %eax
    movl %eax, 280(%rsp)
    movl 76(%r8), %eax
    bswapl %eax
    movl %eax, 284(%rsp)
    movl 80(%r8), %eax
    bswapl %eax
    movl %eax, 288(%rsp)
    movl 84(%r8), %eax
    bswapl %eax
    movl %eax, 292(%rsp)
    movl 88(%r8), %eax
    bswapl %eax
    movl %eax, 296(%rsp)
    movl 92(%r8), %eax
    bswapl %eax
    movl %eax, 300(%rsp)
    movl 96(%r8), %eax
    bswapl %eax
    movl %eax, 304(%rsp)
    movl 100(%r8), %eax
    bswapl %eax
    movl %eax, 308(%rsp)
    movl 104(%r8), %eax
    bswapl %eax
    movl %eax, 312(%rsp)
    movl 108(%r8), %eax
    bswapl %eax
    movl %eax, 316(%rsp)
    movl 112(%r8), %eax
    bswapl %eax
    movl %eax, 320(%rsp)
    movl 116(%r8), %eax
    bswapl %eax
    movl %eax, 324(%rsp)
    movl 120(%r8), %eax
    bswapl %eax
    movl %eax, 328(%rsp)
    movl 124(%r8), %eax
    bswapl %eax
    movl %eax, 332(%rsp)
    movl %r12d, 544(%rsp)
    movl %r13d, 548(%rsp)
    movl %r14d, 552(%rsp)
    movl %r15d, 556(%rsp)
    movl %ebx, 560(%rsp)
    movl %ebp, 564(%rsp)
    movl %esi, 568(%rsp)
    movl %edi, 572(%rsp)
    leaq 0(%rsp), %r11
    call .Lsm3_rounds
    xorl 544(%rsp), %r12d
    movl %r12d, 0(%rsp)
    xorl 548(%rsp), %r13d
    movl %r13d, 4(%rsp)
    xorl 552(%rsp), %r14d
    movl %r14d, 8(%rsp)
    xorl 556(%rsp), %r15d
    movl %r15d, 12(%rsp)
    xorl 560(%rsp), %ebx
    movl %ebx, 16(%rsp)
    xorl 564(%rsp), %ebp
    movl %ebp, 20(%rsp)
    xorl 568(%rsp), %esi
    movl %esi, 24(%rsp)
    xorl 572(%rsp), %edi
    movl %edi, 28(%rsp)
    movl 0(%rsp), %r12d
    movl 4(%rsp), %r13d
    movl 8(%rsp), %r14d
    movl 12(%rsp), %r15d
    movl 16(%rsp), %ebx
    movl 20(%rsp), %ebp
    movl 24(%rsp), %esi
    movl 28(%rsp), %edi
    movl %r12d, 544(%rsp)
    movl %r13d, 548(%rsp)
    movl %r14d, 552(%rsp)
    movl %r15d, 556(%rsp)
    movl %ebx, 560(%rsp)
    movl %ebp, 564(%rsp)
    movl %esi, 568(%rsp)
    movl %edi, 572(%rsp)
    leaq 272(%rsp), %r11
    call .Lsm3_rounds
    xorl 544(%rsp), %r12d
    movl %r12d, 0(%rsp)
    xorl 548(%rsp), %r13d
    movl %r13d, 4(%rsp)
    xorl 552(%rsp), %r14d
    movl %r14d, 8(%rsp)
    xorl 556(%rsp), %r15d
    movl %r15d, 12(%rsp)
    xorl 560(%rsp), %ebx
    movl %ebx, 16(%rsp)
    xorl 564(%rsp), %ebp
    movl %ebp, 20(%rsp)
    xorl 568(%rsp), %esi
    movl %esi, 24(%rsp)
    xorl 572(%rsp), %edi
    movl %edi, 28(%rsp)
    movl 0(%rsp), %r12d
    movl 4(%rsp), %r13d
    movl 8(%rsp), %r14d
    movl 12(%rsp), %r15d
    movl 16(%rsp), %ebx
    movl 20(%rsp), %ebp
    movl 24(%rsp), %esi
    movl 28(%rsp), %edi
    addq $128, 584(%rsp)
    subq $2, 592(%rsp)
    cmpq $2, 592(%rsp)
    jae .Lsm3_pair
    cmpq $0, 592(%rsp)
    je .Lsm3_store
.p2align 4
.Lsm3_one:
    movq 584(%rsp), %r8
    cmpq $1, 592(%rsp)
    jbe .Lsm3_one_load
    prefetcht0 64(%r8)
.Lsm3_one_load:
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
    movl %r12d, 544(%rsp)
    movl %r13d, 548(%rsp)
    movl %r14d, 552(%rsp)
    movl %r15d, 556(%rsp)
    movl %ebx, 560(%rsp)
    movl %ebp, 564(%rsp)
    movl %esi, 568(%rsp)
    movl %edi, 572(%rsp)
    leaq 0(%rsp), %r11
    call .Lsm3_rounds
    xorl 544(%rsp), %r12d
    movl %r12d, 0(%rsp)
    xorl 548(%rsp), %r13d
    movl %r13d, 4(%rsp)
    xorl 552(%rsp), %r14d
    movl %r14d, 8(%rsp)
    xorl 556(%rsp), %r15d
    movl %r15d, 12(%rsp)
    xorl 560(%rsp), %ebx
    movl %ebx, 16(%rsp)
    xorl 564(%rsp), %ebp
    movl %ebp, 20(%rsp)
    xorl 568(%rsp), %esi
    movl %esi, 24(%rsp)
    xorl 572(%rsp), %edi
    movl %edi, 28(%rsp)
    movl 0(%rsp), %r12d
    movl 4(%rsp), %r13d
    movl 8(%rsp), %r14d
    movl 12(%rsp), %r15d
    movl 16(%rsp), %ebx
    movl 20(%rsp), %ebp
    movl 24(%rsp), %esi
    movl 28(%rsp), %edi
    addq $64, 584(%rsp)
    decq 592(%rsp)
    jnz .Lsm3_one
.Lsm3_store:
    movq 576(%rsp), %r8
    movl %r12d, 0(%r8)
    movl %r13d, 4(%r8)
    movl %r14d, 8(%r8)
    movl %r15d, 12(%r8)
    movl %ebx, 16(%r8)
    movl %ebp, 20(%r8)
    movl %esi, 24(%r8)
    movl %edi, 28(%r8)
    jmp .Lsm3_done
.p2align 5
.Lsm3_rounds:
    /* round 0 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x79CC4519, %edx
    rorxl $25, %edx, %eax
    movl 0(%r11), %r8d
    movl 16(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebx, %r10d
    xorl %ebp, %r10d
    xorl %esi, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 0(%r11), %eax
    xorl 28(%r11), %eax
    rorxl $17, 52(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 12(%r11), %ecx
    xorl %ecx, %eax
    xorl 40(%r11), %eax
    movl %eax, 64(%r11)
    /* round 1 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0xF3988A32, %edx
    rorxl $25, %edx, %eax
    movl 4(%r11), %r8d
    movl 20(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    xorl %r13d, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %edi, %r10d
    xorl %ebx, %r10d
    xorl %ebp, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 4(%r11), %eax
    xorl 32(%r11), %eax
    rorxl $17, 56(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 16(%r11), %ecx
    xorl %ecx, %eax
    xorl 44(%r11), %eax
    movl %eax, 68(%r11)
    /* round 2 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0xE7311465, %edx
    rorxl $25, %edx, %eax
    movl 8(%r11), %r8d
    movl 24(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    xorl %r12d, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %esi, %r10d
    xorl %edi, %r10d
    xorl %ebx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 8(%r11), %eax
    xorl 36(%r11), %eax
    rorxl $17, 60(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 20(%r11), %ecx
    xorl %ecx, %eax
    xorl 48(%r11), %eax
    movl %eax, 72(%r11)
    /* round 3 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xCE6228CB, %edx
    rorxl $25, %edx, %eax
    movl 12(%r11), %r8d
    movl 28(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    xorl %r15d, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %ebp, %r10d
    xorl %esi, %r10d
    xorl %edi, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 12(%r11), %eax
    xorl 40(%r11), %eax
    rorxl $17, 64(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 24(%r11), %ecx
    xorl %ecx, %eax
    xorl 52(%r11), %eax
    movl %eax, 76(%r11)
    /* round 4 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x9CC45197, %edx
    rorxl $25, %edx, %eax
    movl 16(%r11), %r8d
    movl 32(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebx, %r10d
    xorl %ebp, %r10d
    xorl %esi, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 16(%r11), %eax
    xorl 44(%r11), %eax
    rorxl $17, 68(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 28(%r11), %ecx
    xorl %ecx, %eax
    xorl 56(%r11), %eax
    movl %eax, 80(%r11)
    /* round 5 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x3988A32F, %edx
    rorxl $25, %edx, %eax
    movl 20(%r11), %r8d
    movl 36(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    xorl %r13d, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %edi, %r10d
    xorl %ebx, %r10d
    xorl %ebp, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 20(%r11), %eax
    xorl 48(%r11), %eax
    rorxl $17, 72(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 32(%r11), %ecx
    xorl %ecx, %eax
    xorl 60(%r11), %eax
    movl %eax, 84(%r11)
    /* round 6 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x7311465E, %edx
    rorxl $25, %edx, %eax
    movl 24(%r11), %r8d
    movl 40(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    xorl %r12d, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %esi, %r10d
    xorl %edi, %r10d
    xorl %ebx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 24(%r11), %eax
    xorl 52(%r11), %eax
    rorxl $17, 76(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 36(%r11), %ecx
    xorl %ecx, %eax
    xorl 64(%r11), %eax
    movl %eax, 88(%r11)
    /* round 7 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xE6228CBC, %edx
    rorxl $25, %edx, %eax
    movl 28(%r11), %r8d
    movl 44(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    xorl %r15d, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %ebp, %r10d
    xorl %esi, %r10d
    xorl %edi, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 28(%r11), %eax
    xorl 56(%r11), %eax
    rorxl $17, 80(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 40(%r11), %ecx
    xorl %ecx, %eax
    xorl 68(%r11), %eax
    movl %eax, 92(%r11)
    /* round 8 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0xCC451979, %edx
    rorxl $25, %edx, %eax
    movl 32(%r11), %r8d
    movl 48(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebx, %r10d
    xorl %ebp, %r10d
    xorl %esi, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 32(%r11), %eax
    xorl 60(%r11), %eax
    rorxl $17, 84(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 44(%r11), %ecx
    xorl %ecx, %eax
    xorl 72(%r11), %eax
    movl %eax, 96(%r11)
    /* round 9 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x988A32F3, %edx
    rorxl $25, %edx, %eax
    movl 36(%r11), %r8d
    movl 52(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    xorl %r13d, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %edi, %r10d
    xorl %ebx, %r10d
    xorl %ebp, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 36(%r11), %eax
    xorl 64(%r11), %eax
    rorxl $17, 88(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 48(%r11), %ecx
    xorl %ecx, %eax
    xorl 76(%r11), %eax
    movl %eax, 100(%r11)
    /* round 10 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x311465E7, %edx
    rorxl $25, %edx, %eax
    movl 40(%r11), %r8d
    movl 56(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    xorl %r12d, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %esi, %r10d
    xorl %edi, %r10d
    xorl %ebx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 40(%r11), %eax
    xorl 68(%r11), %eax
    rorxl $17, 92(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 52(%r11), %ecx
    xorl %ecx, %eax
    xorl 80(%r11), %eax
    movl %eax, 104(%r11)
    /* round 11 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x6228CBCE, %edx
    rorxl $25, %edx, %eax
    movl 44(%r11), %r8d
    movl 60(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    xorl %r15d, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %ebp, %r10d
    xorl %esi, %r10d
    xorl %edi, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 44(%r11), %eax
    xorl 72(%r11), %eax
    rorxl $17, 96(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 56(%r11), %ecx
    xorl %ecx, %eax
    xorl 84(%r11), %eax
    movl %eax, 108(%r11)
    /* round 12 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0xC451979C, %edx
    rorxl $25, %edx, %eax
    movl 48(%r11), %r8d
    movl 64(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebx, %r10d
    xorl %ebp, %r10d
    xorl %esi, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 48(%r11), %eax
    xorl 76(%r11), %eax
    rorxl $17, 100(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 60(%r11), %ecx
    xorl %ecx, %eax
    xorl 88(%r11), %eax
    movl %eax, 112(%r11)
    /* round 13 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x88A32F39, %edx
    rorxl $25, %edx, %eax
    movl 52(%r11), %r8d
    movl 68(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    xorl %r13d, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %edi, %r10d
    xorl %ebx, %r10d
    xorl %ebp, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 52(%r11), %eax
    xorl 80(%r11), %eax
    rorxl $17, 104(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 64(%r11), %ecx
    xorl %ecx, %eax
    xorl 92(%r11), %eax
    movl %eax, 116(%r11)
    /* round 14 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x11465E73, %edx
    rorxl $25, %edx, %eax
    movl 56(%r11), %r8d
    movl 72(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    xorl %r12d, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %esi, %r10d
    xorl %edi, %r10d
    xorl %ebx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 56(%r11), %eax
    xorl 84(%r11), %eax
    rorxl $17, 108(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 68(%r11), %ecx
    xorl %ecx, %eax
    xorl 96(%r11), %eax
    movl %eax, 120(%r11)
    /* round 15 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x228CBCE6, %edx
    rorxl $25, %edx, %eax
    movl 60(%r11), %r8d
    movl 76(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    xorl %r15d, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %ebp, %r10d
    xorl %esi, %r10d
    xorl %edi, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 60(%r11), %eax
    xorl 88(%r11), %eax
    rorxl $17, 112(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 72(%r11), %ecx
    xorl %ecx, %eax
    xorl 100(%r11), %eax
    movl %eax, 124(%r11)
    /* round 16 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x9D8A7A87, %edx
    rorxl $25, %edx, %eax
    movl 64(%r11), %r8d
    movl 80(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 64(%r11), %eax
    xorl 92(%r11), %eax
    rorxl $17, 116(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 76(%r11), %ecx
    xorl %ecx, %eax
    xorl 104(%r11), %eax
    movl %eax, 128(%r11)
    /* round 17 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x3B14F50F, %edx
    rorxl $25, %edx, %eax
    movl 68(%r11), %r8d
    movl 84(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 68(%r11), %eax
    xorl 96(%r11), %eax
    rorxl $17, 120(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 80(%r11), %ecx
    xorl %ecx, %eax
    xorl 108(%r11), %eax
    movl %eax, 132(%r11)
    /* round 18 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x7629EA1E, %edx
    rorxl $25, %edx, %eax
    movl 72(%r11), %r8d
    movl 88(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 72(%r11), %eax
    xorl 100(%r11), %eax
    rorxl $17, 124(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 84(%r11), %ecx
    xorl %ecx, %eax
    xorl 112(%r11), %eax
    movl %eax, 136(%r11)
    /* round 19 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xEC53D43C, %edx
    rorxl $25, %edx, %eax
    movl 76(%r11), %r8d
    movl 92(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 76(%r11), %eax
    xorl 104(%r11), %eax
    rorxl $17, 128(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 88(%r11), %ecx
    xorl %ecx, %eax
    xorl 116(%r11), %eax
    movl %eax, 140(%r11)
    /* round 20 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0xD8A7A879, %edx
    rorxl $25, %edx, %eax
    movl 80(%r11), %r8d
    movl 96(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 80(%r11), %eax
    xorl 108(%r11), %eax
    rorxl $17, 132(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 92(%r11), %ecx
    xorl %ecx, %eax
    xorl 120(%r11), %eax
    movl %eax, 144(%r11)
    /* round 21 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0xB14F50F3, %edx
    rorxl $25, %edx, %eax
    movl 84(%r11), %r8d
    movl 100(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 84(%r11), %eax
    xorl 112(%r11), %eax
    rorxl $17, 136(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 96(%r11), %ecx
    xorl %ecx, %eax
    xorl 124(%r11), %eax
    movl %eax, 148(%r11)
    /* round 22 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x629EA1E7, %edx
    rorxl $25, %edx, %eax
    movl 88(%r11), %r8d
    movl 104(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 88(%r11), %eax
    xorl 116(%r11), %eax
    rorxl $17, 140(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 100(%r11), %ecx
    xorl %ecx, %eax
    xorl 128(%r11), %eax
    movl %eax, 152(%r11)
    /* round 23 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xC53D43CE, %edx
    rorxl $25, %edx, %eax
    movl 92(%r11), %r8d
    movl 108(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 92(%r11), %eax
    xorl 120(%r11), %eax
    rorxl $17, 144(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 104(%r11), %ecx
    xorl %ecx, %eax
    xorl 132(%r11), %eax
    movl %eax, 156(%r11)
    /* round 24 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x8A7A879D, %edx
    rorxl $25, %edx, %eax
    movl 96(%r11), %r8d
    movl 112(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 96(%r11), %eax
    xorl 124(%r11), %eax
    rorxl $17, 148(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 108(%r11), %ecx
    xorl %ecx, %eax
    xorl 136(%r11), %eax
    movl %eax, 160(%r11)
    /* round 25 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x14F50F3B, %edx
    rorxl $25, %edx, %eax
    movl 100(%r11), %r8d
    movl 116(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 100(%r11), %eax
    xorl 128(%r11), %eax
    rorxl $17, 152(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 112(%r11), %ecx
    xorl %ecx, %eax
    xorl 140(%r11), %eax
    movl %eax, 164(%r11)
    /* round 26 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x29EA1E76, %edx
    rorxl $25, %edx, %eax
    movl 104(%r11), %r8d
    movl 120(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 104(%r11), %eax
    xorl 132(%r11), %eax
    rorxl $17, 156(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 116(%r11), %ecx
    xorl %ecx, %eax
    xorl 144(%r11), %eax
    movl %eax, 168(%r11)
    /* round 27 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x53D43CEC, %edx
    rorxl $25, %edx, %eax
    movl 108(%r11), %r8d
    movl 124(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 108(%r11), %eax
    xorl 136(%r11), %eax
    rorxl $17, 160(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 120(%r11), %ecx
    xorl %ecx, %eax
    xorl 148(%r11), %eax
    movl %eax, 172(%r11)
    /* round 28 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0xA7A879D8, %edx
    rorxl $25, %edx, %eax
    movl 112(%r11), %r8d
    movl 128(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 112(%r11), %eax
    xorl 140(%r11), %eax
    rorxl $17, 164(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 124(%r11), %ecx
    xorl %ecx, %eax
    xorl 152(%r11), %eax
    movl %eax, 176(%r11)
    /* round 29 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x4F50F3B1, %edx
    rorxl $25, %edx, %eax
    movl 116(%r11), %r8d
    movl 132(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 116(%r11), %eax
    xorl 144(%r11), %eax
    rorxl $17, 168(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 128(%r11), %ecx
    xorl %ecx, %eax
    xorl 156(%r11), %eax
    movl %eax, 180(%r11)
    /* round 30 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x9EA1E762, %edx
    rorxl $25, %edx, %eax
    movl 120(%r11), %r8d
    movl 136(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 120(%r11), %eax
    xorl 148(%r11), %eax
    rorxl $17, 172(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 132(%r11), %ecx
    xorl %ecx, %eax
    xorl 160(%r11), %eax
    movl %eax, 184(%r11)
    /* round 31 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x3D43CEC5, %edx
    rorxl $25, %edx, %eax
    movl 124(%r11), %r8d
    movl 140(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 124(%r11), %eax
    xorl 152(%r11), %eax
    rorxl $17, 176(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 136(%r11), %ecx
    xorl %ecx, %eax
    xorl 164(%r11), %eax
    movl %eax, 188(%r11)
    /* round 32 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x7A879D8A, %edx
    rorxl $25, %edx, %eax
    movl 128(%r11), %r8d
    movl 144(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 128(%r11), %eax
    xorl 156(%r11), %eax
    rorxl $17, 180(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 140(%r11), %ecx
    xorl %ecx, %eax
    xorl 168(%r11), %eax
    movl %eax, 192(%r11)
    /* round 33 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0xF50F3B14, %edx
    rorxl $25, %edx, %eax
    movl 132(%r11), %r8d
    movl 148(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 132(%r11), %eax
    xorl 160(%r11), %eax
    rorxl $17, 184(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 144(%r11), %ecx
    xorl %ecx, %eax
    xorl 172(%r11), %eax
    movl %eax, 196(%r11)
    /* round 34 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0xEA1E7629, %edx
    rorxl $25, %edx, %eax
    movl 136(%r11), %r8d
    movl 152(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 136(%r11), %eax
    xorl 164(%r11), %eax
    rorxl $17, 188(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 148(%r11), %ecx
    xorl %ecx, %eax
    xorl 176(%r11), %eax
    movl %eax, 200(%r11)
    /* round 35 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xD43CEC53, %edx
    rorxl $25, %edx, %eax
    movl 140(%r11), %r8d
    movl 156(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 140(%r11), %eax
    xorl 168(%r11), %eax
    rorxl $17, 192(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 152(%r11), %ecx
    xorl %ecx, %eax
    xorl 180(%r11), %eax
    movl %eax, 204(%r11)
    /* round 36 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0xA879D8A7, %edx
    rorxl $25, %edx, %eax
    movl 144(%r11), %r8d
    movl 160(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 144(%r11), %eax
    xorl 172(%r11), %eax
    rorxl $17, 196(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 156(%r11), %ecx
    xorl %ecx, %eax
    xorl 184(%r11), %eax
    movl %eax, 208(%r11)
    /* round 37 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x50F3B14F, %edx
    rorxl $25, %edx, %eax
    movl 148(%r11), %r8d
    movl 164(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 148(%r11), %eax
    xorl 176(%r11), %eax
    rorxl $17, 200(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 160(%r11), %ecx
    xorl %ecx, %eax
    xorl 188(%r11), %eax
    movl %eax, 212(%r11)
    /* round 38 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0xA1E7629E, %edx
    rorxl $25, %edx, %eax
    movl 152(%r11), %r8d
    movl 168(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 152(%r11), %eax
    xorl 180(%r11), %eax
    rorxl $17, 204(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 164(%r11), %ecx
    xorl %ecx, %eax
    xorl 192(%r11), %eax
    movl %eax, 216(%r11)
    /* round 39 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x43CEC53D, %edx
    rorxl $25, %edx, %eax
    movl 156(%r11), %r8d
    movl 172(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 156(%r11), %eax
    xorl 184(%r11), %eax
    rorxl $17, 208(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 168(%r11), %ecx
    xorl %ecx, %eax
    xorl 196(%r11), %eax
    movl %eax, 220(%r11)
    /* round 40 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x879D8A7A, %edx
    rorxl $25, %edx, %eax
    movl 160(%r11), %r8d
    movl 176(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 160(%r11), %eax
    xorl 188(%r11), %eax
    rorxl $17, 212(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 172(%r11), %ecx
    xorl %ecx, %eax
    xorl 200(%r11), %eax
    movl %eax, 224(%r11)
    /* round 41 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x0F3B14F5, %edx
    rorxl $25, %edx, %eax
    movl 164(%r11), %r8d
    movl 180(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 164(%r11), %eax
    xorl 192(%r11), %eax
    rorxl $17, 216(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 176(%r11), %ecx
    xorl %ecx, %eax
    xorl 204(%r11), %eax
    movl %eax, 228(%r11)
    /* round 42 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x1E7629EA, %edx
    rorxl $25, %edx, %eax
    movl 168(%r11), %r8d
    movl 184(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 168(%r11), %eax
    xorl 196(%r11), %eax
    rorxl $17, 220(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 180(%r11), %ecx
    xorl %ecx, %eax
    xorl 208(%r11), %eax
    movl %eax, 232(%r11)
    /* round 43 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x3CEC53D4, %edx
    rorxl $25, %edx, %eax
    movl 172(%r11), %r8d
    movl 188(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 172(%r11), %eax
    xorl 200(%r11), %eax
    rorxl $17, 224(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 184(%r11), %ecx
    xorl %ecx, %eax
    xorl 212(%r11), %eax
    movl %eax, 236(%r11)
    /* round 44 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x79D8A7A8, %edx
    rorxl $25, %edx, %eax
    movl 176(%r11), %r8d
    movl 192(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 176(%r11), %eax
    xorl 204(%r11), %eax
    rorxl $17, 228(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 188(%r11), %ecx
    xorl %ecx, %eax
    xorl 216(%r11), %eax
    movl %eax, 240(%r11)
    /* round 45 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0xF3B14F50, %edx
    rorxl $25, %edx, %eax
    movl 180(%r11), %r8d
    movl 196(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 180(%r11), %eax
    xorl 208(%r11), %eax
    rorxl $17, 232(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 192(%r11), %ecx
    xorl %ecx, %eax
    xorl 220(%r11), %eax
    movl %eax, 244(%r11)
    /* round 46 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0xE7629EA1, %edx
    rorxl $25, %edx, %eax
    movl 184(%r11), %r8d
    movl 200(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 184(%r11), %eax
    xorl 212(%r11), %eax
    rorxl $17, 236(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 196(%r11), %ecx
    xorl %ecx, %eax
    xorl 224(%r11), %eax
    movl %eax, 248(%r11)
    /* round 47 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xCEC53D43, %edx
    rorxl $25, %edx, %eax
    movl 188(%r11), %r8d
    movl 204(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 188(%r11), %eax
    xorl 216(%r11), %eax
    rorxl $17, 240(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 200(%r11), %ecx
    xorl %ecx, %eax
    xorl 228(%r11), %eax
    movl %eax, 252(%r11)
    /* round 48 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x9D8A7A87, %edx
    rorxl $25, %edx, %eax
    movl 192(%r11), %r8d
    movl 208(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    movl 192(%r11), %eax
    xorl 220(%r11), %eax
    rorxl $17, 244(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 204(%r11), %ecx
    xorl %ecx, %eax
    xorl 232(%r11), %eax
    movl %eax, 256(%r11)
    /* round 49 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x3B14F50F, %edx
    rorxl $25, %edx, %eax
    movl 196(%r11), %r8d
    movl 212(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    movl 196(%r11), %eax
    xorl 224(%r11), %eax
    rorxl $17, 248(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 208(%r11), %ecx
    xorl %ecx, %eax
    xorl 236(%r11), %eax
    movl %eax, 260(%r11)
    /* round 50 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x7629EA1E, %edx
    rorxl $25, %edx, %eax
    movl 200(%r11), %r8d
    movl 216(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    movl 200(%r11), %eax
    xorl 228(%r11), %eax
    rorxl $17, 252(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 212(%r11), %ecx
    xorl %ecx, %eax
    xorl 240(%r11), %eax
    movl %eax, 264(%r11)
    /* round 51 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xEC53D43C, %edx
    rorxl $25, %edx, %eax
    movl 204(%r11), %r8d
    movl 220(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    movl 204(%r11), %eax
    xorl 232(%r11), %eax
    rorxl $17, 256(%r11), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %ecx
    rorxl $9, %eax, %edx
    xorl %ecx, %eax
    xorl %edx, %eax
    rorxl $25, 216(%r11), %ecx
    xorl %ecx, %eax
    xorl 244(%r11), %eax
    movl %eax, 268(%r11)
    /* round 52 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0xD8A7A879, %edx
    rorxl $25, %edx, %eax
    movl 208(%r11), %r8d
    movl 224(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    /* round 53 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0xB14F50F3, %edx
    rorxl $25, %edx, %eax
    movl 212(%r11), %r8d
    movl 228(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    /* round 54 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x629EA1E7, %edx
    rorxl $25, %edx, %eax
    movl 216(%r11), %r8d
    movl 232(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    /* round 55 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0xC53D43CE, %edx
    rorxl $25, %edx, %eax
    movl 220(%r11), %r8d
    movl 236(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    /* round 56 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0x8A7A879D, %edx
    rorxl $25, %edx, %eax
    movl 224(%r11), %r8d
    movl 240(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    /* round 57 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x14F50F3B, %edx
    rorxl $25, %edx, %eax
    movl 228(%r11), %r8d
    movl 244(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    /* round 58 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x29EA1E76, %edx
    rorxl $25, %edx, %eax
    movl 232(%r11), %r8d
    movl 248(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    /* round 59 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x53D43CEC, %edx
    rorxl $25, %edx, %eax
    movl 236(%r11), %r8d
    movl 252(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    /* round 60 */
    rorxl $20, %r12d, %ecx
    movl %ecx, %edx
    addl %ebx, %edx
    addl $0xA7A879D8, %edx
    rorxl $25, %edx, %eax
    movl 240(%r11), %r8d
    movl 256(%r11), %r9d
    xorl %r8d, %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    movl %r12d, %edx
    andl %r13d, %edx
    andl %r14d, %r10d
    orl %edx, %r10d
    addl %r10d, %r15d
    addl %r9d, %r15d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r15d
    movl %ebp, %r10d
    andl %ebx, %r10d
    andnl %esi, %ebx, %edx
    orl %edx, %r10d
    addl %r10d, %edi
    addl %r8d, %edi
    addl %eax, %edi
    rorxl $23, %r13d, %r13d
    rorxl $13, %ebp, %ebp
    rorxl $23, %edi, %ecx
    rorxl $15, %edi, %edx
    xorl %ecx, %edi
    xorl %edx, %edi
    /* round 61 */
    rorxl $20, %r15d, %ecx
    movl %ecx, %edx
    addl %edi, %edx
    addl $0x4F50F3B1, %edx
    rorxl $25, %edx, %eax
    movl 244(%r11), %r8d
    movl 260(%r11), %r9d
    xorl %r8d, %r9d
    movl %r15d, %r10d
    xorl %r12d, %r10d
    movl %r15d, %edx
    andl %r12d, %edx
    andl %r13d, %r10d
    orl %edx, %r10d
    addl %r10d, %r14d
    addl %r9d, %r14d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r14d
    movl %ebx, %r10d
    andl %edi, %r10d
    andnl %ebp, %edi, %edx
    orl %edx, %r10d
    addl %r10d, %esi
    addl %r8d, %esi
    addl %eax, %esi
    rorxl $23, %r12d, %r12d
    rorxl $13, %ebx, %ebx
    rorxl $23, %esi, %ecx
    rorxl $15, %esi, %edx
    xorl %ecx, %esi
    xorl %edx, %esi
    /* round 62 */
    rorxl $20, %r14d, %ecx
    movl %ecx, %edx
    addl %esi, %edx
    addl $0x9EA1E762, %edx
    rorxl $25, %edx, %eax
    movl 248(%r11), %r8d
    movl 264(%r11), %r9d
    xorl %r8d, %r9d
    movl %r14d, %r10d
    xorl %r15d, %r10d
    movl %r14d, %edx
    andl %r15d, %edx
    andl %r12d, %r10d
    orl %edx, %r10d
    addl %r10d, %r13d
    addl %r9d, %r13d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r13d
    movl %edi, %r10d
    andl %esi, %r10d
    andnl %ebx, %esi, %edx
    orl %edx, %r10d
    addl %r10d, %ebp
    addl %r8d, %ebp
    addl %eax, %ebp
    rorxl $23, %r15d, %r15d
    rorxl $13, %edi, %edi
    rorxl $23, %ebp, %ecx
    rorxl $15, %ebp, %edx
    xorl %ecx, %ebp
    xorl %edx, %ebp
    /* round 63 */
    rorxl $20, %r13d, %ecx
    movl %ecx, %edx
    addl %ebp, %edx
    addl $0x3D43CEC5, %edx
    rorxl $25, %edx, %eax
    movl 252(%r11), %r8d
    movl 268(%r11), %r9d
    xorl %r8d, %r9d
    movl %r13d, %r10d
    xorl %r14d, %r10d
    movl %r13d, %edx
    andl %r14d, %edx
    andl %r15d, %r10d
    orl %edx, %r10d
    addl %r10d, %r12d
    addl %r9d, %r12d
    movl %eax, %r10d
    xorl %ecx, %r10d
    addl %r10d, %r12d
    movl %esi, %r10d
    andl %ebp, %r10d
    andnl %edi, %ebp, %edx
    orl %edx, %r10d
    addl %r10d, %ebx
    addl %r8d, %ebx
    addl %eax, %ebx
    rorxl $23, %r14d, %r14d
    rorxl $13, %esi, %esi
    rorxl $23, %ebx, %ecx
    rorxl $15, %ebx, %edx
    xorl %ecx, %ebx
    xorl %edx, %ebx
    ret
.Lsm3_done:
#if defined(_WIN64) || defined(__CYGWIN__)
    addq $608, %rsp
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
    addq $608, %rsp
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

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
