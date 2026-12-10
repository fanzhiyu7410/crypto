/* cryptolib SM3 x86-64 BMI2 (self-authored, single-stream) */
/* void cl_sm3_blocks_asm(uint32_t state[8], const uint8_t *data, size_t n); */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
.arch generic64
.arch .bmi2
.text
.section .rdata,"dr"
.p2align 5
SM3_TJ:
    .long 0x79CC4519, 0xF3988A32, 0xE7311465, 0xCE6228CB
    .long 0x9CC45197, 0x3988A32F, 0x7311465E, 0xE6228CBC
    .long 0xCC451979, 0x988A32F3, 0x311465E7, 0x6228CBCE
    .long 0xC451979C, 0x88A32F39, 0x11465E73, 0x228CBCE6
    .long 0x9D8A7A87, 0x3B14F50F, 0x7629EA1E, 0xEC53D43C
    .long 0xD8A7A879, 0xB14F50F3, 0x629EA1E7, 0xC53D43CE
    .long 0x8A7A879D, 0x14F50F3B, 0x29EA1E76, 0x53D43CEC
    .long 0xA7A879D8, 0x4F50F3B1, 0x9EA1E762, 0x3D43CEC5
    .long 0x7A879D8A, 0xF50F3B14, 0xEA1E7629, 0xD43CEC53
    .long 0xA879D8A7, 0x50F3B14F, 0xA1E7629E, 0x43CEC53D
    .long 0x879D8A7A, 0x0F3B14F5, 0x1E7629EA, 0x3CEC53D4
    .long 0x79D8A7A8, 0xF3B14F50, 0xE7629EA1, 0xCEC53D43
    .long 0x9D8A7A87, 0x3B14F50F, 0x7629EA1E, 0xEC53D43C
    .long 0xD8A7A879, 0xB14F50F3, 0x629EA1E7, 0xC53D43CE
    .long 0x8A7A879D, 0x14F50F3B, 0x29EA1E76, 0x53D43CEC
    .long 0xA7A879D8, 0x4F50F3B1, 0x9EA1E762, 0x3D43CEC5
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
    subq $336, %rsp
    movq %rcx, 304(%rsp)
    movq %rdx, 312(%rsp)
    movq %r8, 320(%rsp)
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
    subq $336, %rsp
    movq %rdi, 304(%rsp)
    movq %rsi, 312(%rsp)
    movq %rdx, 320(%rsp)
#endif
    cmpq $0, 320(%rsp)
    je .Lsm3_done
    movq 304(%rsp), %r8
    movl 0(%r8), %r12d
    movl 4(%r8), %r13d
    movl 8(%r8), %r14d
    movl 12(%r8), %r15d
    movl 16(%r8), %ebx
    movl 20(%r8), %ebp
    movl 24(%r8), %esi
    movl 28(%r8), %edi
.Lsm3_block:
    movq 312(%rsp), %r8
    cmpq $1, 320(%rsp)
    jbe 1f
    prefetcht0 64(%r8)
    prefetcht0 128(%r8)
1:
    movl %r12d, 272(%rsp)
    movl %r13d, 276(%rsp)
    movl %r14d, 280(%rsp)
    movl %r15d, 284(%rsp)
    movl %ebx, 288(%rsp)
    movl %ebp, 292(%rsp)
    movl %esi, 296(%rsp)
    movl %edi, 300(%rsp)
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
    /* sm3 round 0 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+0(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 0(%rsp), %r9d
    xorl 16(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 0(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[16] */
    movl 0(%rsp), %eax
    xorl 28(%rsp), %eax
    rorxl $17, 52(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 12(%rsp), %ecx
    xorl %ecx, %eax
    xorl 40(%rsp), %eax
    movl %eax, 64(%rsp)
    /* sm3 round 1 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+4(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 4(%rsp), %r9d
    xorl 20(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 4(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[17] */
    movl 4(%rsp), %eax
    xorl 32(%rsp), %eax
    rorxl $17, 56(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 16(%rsp), %ecx
    xorl %ecx, %eax
    xorl 44(%rsp), %eax
    movl %eax, 68(%rsp)
    /* sm3 round 2 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+8(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 8(%rsp), %r9d
    xorl 24(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 8(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[18] */
    movl 8(%rsp), %eax
    xorl 36(%rsp), %eax
    rorxl $17, 60(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 20(%rsp), %ecx
    xorl %ecx, %eax
    xorl 48(%rsp), %eax
    movl %eax, 72(%rsp)
    /* sm3 round 3 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+12(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 12(%rsp), %r9d
    xorl 28(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 12(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[19] */
    movl 12(%rsp), %eax
    xorl 40(%rsp), %eax
    rorxl $17, 64(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 24(%rsp), %ecx
    xorl %ecx, %eax
    xorl 52(%rsp), %eax
    movl %eax, 76(%rsp)
    /* sm3 round 4 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+16(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 16(%rsp), %r9d
    xorl 32(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 16(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[20] */
    movl 16(%rsp), %eax
    xorl 44(%rsp), %eax
    rorxl $17, 68(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 28(%rsp), %ecx
    xorl %ecx, %eax
    xorl 56(%rsp), %eax
    movl %eax, 80(%rsp)
    /* sm3 round 5 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+20(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 20(%rsp), %r9d
    xorl 36(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 20(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[21] */
    movl 20(%rsp), %eax
    xorl 48(%rsp), %eax
    rorxl $17, 72(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 32(%rsp), %ecx
    xorl %ecx, %eax
    xorl 60(%rsp), %eax
    movl %eax, 84(%rsp)
    /* sm3 round 6 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+24(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 24(%rsp), %r9d
    xorl 40(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 24(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[22] */
    movl 24(%rsp), %eax
    xorl 52(%rsp), %eax
    rorxl $17, 76(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 36(%rsp), %ecx
    xorl %ecx, %eax
    xorl 64(%rsp), %eax
    movl %eax, 88(%rsp)
    /* sm3 round 7 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+28(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 28(%rsp), %r9d
    xorl 44(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 28(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[23] */
    movl 28(%rsp), %eax
    xorl 56(%rsp), %eax
    rorxl $17, 80(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 40(%rsp), %ecx
    xorl %ecx, %eax
    xorl 68(%rsp), %eax
    movl %eax, 92(%rsp)
    /* sm3 round 8 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+32(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 32(%rsp), %r9d
    xorl 48(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 32(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[24] */
    movl 32(%rsp), %eax
    xorl 60(%rsp), %eax
    rorxl $17, 84(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 44(%rsp), %ecx
    xorl %ecx, %eax
    xorl 72(%rsp), %eax
    movl %eax, 96(%rsp)
    /* sm3 round 9 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+36(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 36(%rsp), %r9d
    xorl 52(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 36(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[25] */
    movl 36(%rsp), %eax
    xorl 64(%rsp), %eax
    rorxl $17, 88(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 48(%rsp), %ecx
    xorl %ecx, %eax
    xorl 76(%rsp), %eax
    movl %eax, 100(%rsp)
    /* sm3 round 10 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+40(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 40(%rsp), %r9d
    xorl 56(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 40(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[26] */
    movl 40(%rsp), %eax
    xorl 68(%rsp), %eax
    rorxl $17, 92(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 52(%rsp), %ecx
    xorl %ecx, %eax
    xorl 80(%rsp), %eax
    movl %eax, 104(%rsp)
    /* sm3 round 11 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+44(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 44(%rsp), %r9d
    xorl 60(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 44(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[27] */
    movl 44(%rsp), %eax
    xorl 72(%rsp), %eax
    rorxl $17, 96(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 56(%rsp), %ecx
    xorl %ecx, %eax
    xorl 84(%rsp), %eax
    movl %eax, 108(%rsp)
    /* sm3 round 12 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+48(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 48(%rsp), %r9d
    xorl 64(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 48(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[28] */
    movl 48(%rsp), %eax
    xorl 76(%rsp), %eax
    rorxl $17, 100(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 60(%rsp), %ecx
    xorl %ecx, %eax
    xorl 88(%rsp), %eax
    movl %eax, 112(%rsp)
    /* sm3 round 13 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+52(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 52(%rsp), %r9d
    xorl 68(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 52(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[29] */
    movl 52(%rsp), %eax
    xorl 80(%rsp), %eax
    rorxl $17, 104(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 64(%rsp), %ecx
    xorl %ecx, %eax
    xorl 92(%rsp), %eax
    movl %eax, 116(%rsp)
    /* sm3 round 14 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+56(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 56(%rsp), %r9d
    xorl 72(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 56(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[30] */
    movl 56(%rsp), %eax
    xorl 84(%rsp), %eax
    rorxl $17, 108(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 68(%rsp), %ecx
    xorl %ecx, %eax
    xorl 96(%rsp), %eax
    movl %eax, 120(%rsp)
    /* sm3 round 15 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+60(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 60(%rsp), %r9d
    xorl 76(%rsp), %r9d
    movl %r12d, %r10d
    xorl %r13d, %r10d
    xorl %r14d, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    xorl %ebp, %r9d
    xorl %esi, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 60(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[31] */
    movl 60(%rsp), %eax
    xorl 88(%rsp), %eax
    rorxl $17, 112(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 72(%rsp), %ecx
    xorl %ecx, %eax
    xorl 100(%rsp), %eax
    movl %eax, 124(%rsp)
    /* sm3 round 16 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+64(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 64(%rsp), %r9d
    xorl 80(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 64(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[32] */
    movl 64(%rsp), %eax
    xorl 92(%rsp), %eax
    rorxl $17, 116(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 76(%rsp), %ecx
    xorl %ecx, %eax
    xorl 104(%rsp), %eax
    movl %eax, 128(%rsp)
    /* sm3 round 17 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+68(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 68(%rsp), %r9d
    xorl 84(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 68(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[33] */
    movl 68(%rsp), %eax
    xorl 96(%rsp), %eax
    rorxl $17, 120(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 80(%rsp), %ecx
    xorl %ecx, %eax
    xorl 108(%rsp), %eax
    movl %eax, 132(%rsp)
    /* sm3 round 18 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+72(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 72(%rsp), %r9d
    xorl 88(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 72(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[34] */
    movl 72(%rsp), %eax
    xorl 100(%rsp), %eax
    rorxl $17, 124(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 84(%rsp), %ecx
    xorl %ecx, %eax
    xorl 112(%rsp), %eax
    movl %eax, 136(%rsp)
    /* sm3 round 19 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+76(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 76(%rsp), %r9d
    xorl 92(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 76(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[35] */
    movl 76(%rsp), %eax
    xorl 104(%rsp), %eax
    rorxl $17, 128(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 88(%rsp), %ecx
    xorl %ecx, %eax
    xorl 116(%rsp), %eax
    movl %eax, 140(%rsp)
    /* sm3 round 20 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+80(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 80(%rsp), %r9d
    xorl 96(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 80(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[36] */
    movl 80(%rsp), %eax
    xorl 108(%rsp), %eax
    rorxl $17, 132(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 92(%rsp), %ecx
    xorl %ecx, %eax
    xorl 120(%rsp), %eax
    movl %eax, 144(%rsp)
    /* sm3 round 21 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+84(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 84(%rsp), %r9d
    xorl 100(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 84(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[37] */
    movl 84(%rsp), %eax
    xorl 112(%rsp), %eax
    rorxl $17, 136(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 96(%rsp), %ecx
    xorl %ecx, %eax
    xorl 124(%rsp), %eax
    movl %eax, 148(%rsp)
    /* sm3 round 22 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+88(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 88(%rsp), %r9d
    xorl 104(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 88(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[38] */
    movl 88(%rsp), %eax
    xorl 116(%rsp), %eax
    rorxl $17, 140(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 100(%rsp), %ecx
    xorl %ecx, %eax
    xorl 128(%rsp), %eax
    movl %eax, 152(%rsp)
    /* sm3 round 23 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+92(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 92(%rsp), %r9d
    xorl 108(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 92(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[39] */
    movl 92(%rsp), %eax
    xorl 120(%rsp), %eax
    rorxl $17, 144(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 104(%rsp), %ecx
    xorl %ecx, %eax
    xorl 132(%rsp), %eax
    movl %eax, 156(%rsp)
    /* sm3 round 24 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+96(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 96(%rsp), %r9d
    xorl 112(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 96(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[40] */
    movl 96(%rsp), %eax
    xorl 124(%rsp), %eax
    rorxl $17, 148(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 108(%rsp), %ecx
    xorl %ecx, %eax
    xorl 136(%rsp), %eax
    movl %eax, 160(%rsp)
    /* sm3 round 25 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+100(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 100(%rsp), %r9d
    xorl 116(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 100(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[41] */
    movl 100(%rsp), %eax
    xorl 128(%rsp), %eax
    rorxl $17, 152(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 112(%rsp), %ecx
    xorl %ecx, %eax
    xorl 140(%rsp), %eax
    movl %eax, 164(%rsp)
    /* sm3 round 26 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+104(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 104(%rsp), %r9d
    xorl 120(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 104(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[42] */
    movl 104(%rsp), %eax
    xorl 132(%rsp), %eax
    rorxl $17, 156(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 116(%rsp), %ecx
    xorl %ecx, %eax
    xorl 144(%rsp), %eax
    movl %eax, 168(%rsp)
    /* sm3 round 27 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+108(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 108(%rsp), %r9d
    xorl 124(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 108(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[43] */
    movl 108(%rsp), %eax
    xorl 136(%rsp), %eax
    rorxl $17, 160(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 120(%rsp), %ecx
    xorl %ecx, %eax
    xorl 148(%rsp), %eax
    movl %eax, 172(%rsp)
    /* sm3 round 28 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+112(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 112(%rsp), %r9d
    xorl 128(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 112(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[44] */
    movl 112(%rsp), %eax
    xorl 140(%rsp), %eax
    rorxl $17, 164(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 124(%rsp), %ecx
    xorl %ecx, %eax
    xorl 152(%rsp), %eax
    movl %eax, 176(%rsp)
    /* sm3 round 29 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+116(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 116(%rsp), %r9d
    xorl 132(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 116(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[45] */
    movl 116(%rsp), %eax
    xorl 144(%rsp), %eax
    rorxl $17, 168(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 128(%rsp), %ecx
    xorl %ecx, %eax
    xorl 156(%rsp), %eax
    movl %eax, 180(%rsp)
    /* sm3 round 30 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+120(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 120(%rsp), %r9d
    xorl 136(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 120(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[46] */
    movl 120(%rsp), %eax
    xorl 148(%rsp), %eax
    rorxl $17, 172(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 132(%rsp), %ecx
    xorl %ecx, %eax
    xorl 160(%rsp), %eax
    movl %eax, 184(%rsp)
    /* sm3 round 31 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+124(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 124(%rsp), %r9d
    xorl 140(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 124(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[47] */
    movl 124(%rsp), %eax
    xorl 152(%rsp), %eax
    rorxl $17, 176(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 136(%rsp), %ecx
    xorl %ecx, %eax
    xorl 164(%rsp), %eax
    movl %eax, 188(%rsp)
    /* sm3 round 32 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+128(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 128(%rsp), %r9d
    xorl 144(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 128(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[48] */
    movl 128(%rsp), %eax
    xorl 156(%rsp), %eax
    rorxl $17, 180(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 140(%rsp), %ecx
    xorl %ecx, %eax
    xorl 168(%rsp), %eax
    movl %eax, 192(%rsp)
    /* sm3 round 33 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+132(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 132(%rsp), %r9d
    xorl 148(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 132(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[49] */
    movl 132(%rsp), %eax
    xorl 160(%rsp), %eax
    rorxl $17, 184(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 144(%rsp), %ecx
    xorl %ecx, %eax
    xorl 172(%rsp), %eax
    movl %eax, 196(%rsp)
    /* sm3 round 34 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+136(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 136(%rsp), %r9d
    xorl 152(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 136(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[50] */
    movl 136(%rsp), %eax
    xorl 164(%rsp), %eax
    rorxl $17, 188(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 148(%rsp), %ecx
    xorl %ecx, %eax
    xorl 176(%rsp), %eax
    movl %eax, 200(%rsp)
    /* sm3 round 35 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+140(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 140(%rsp), %r9d
    xorl 156(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 140(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[51] */
    movl 140(%rsp), %eax
    xorl 168(%rsp), %eax
    rorxl $17, 192(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 152(%rsp), %ecx
    xorl %ecx, %eax
    xorl 180(%rsp), %eax
    movl %eax, 204(%rsp)
    /* sm3 round 36 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+144(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 144(%rsp), %r9d
    xorl 160(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 144(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[52] */
    movl 144(%rsp), %eax
    xorl 172(%rsp), %eax
    rorxl $17, 196(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 156(%rsp), %ecx
    xorl %ecx, %eax
    xorl 184(%rsp), %eax
    movl %eax, 208(%rsp)
    /* sm3 round 37 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+148(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 148(%rsp), %r9d
    xorl 164(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 148(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[53] */
    movl 148(%rsp), %eax
    xorl 176(%rsp), %eax
    rorxl $17, 200(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 160(%rsp), %ecx
    xorl %ecx, %eax
    xorl 188(%rsp), %eax
    movl %eax, 212(%rsp)
    /* sm3 round 38 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+152(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 152(%rsp), %r9d
    xorl 168(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 152(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[54] */
    movl 152(%rsp), %eax
    xorl 180(%rsp), %eax
    rorxl $17, 204(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 164(%rsp), %ecx
    xorl %ecx, %eax
    xorl 192(%rsp), %eax
    movl %eax, 216(%rsp)
    /* sm3 round 39 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+156(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 156(%rsp), %r9d
    xorl 172(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 156(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[55] */
    movl 156(%rsp), %eax
    xorl 184(%rsp), %eax
    rorxl $17, 208(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 168(%rsp), %ecx
    xorl %ecx, %eax
    xorl 196(%rsp), %eax
    movl %eax, 220(%rsp)
    /* sm3 round 40 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+160(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 160(%rsp), %r9d
    xorl 176(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 160(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[56] */
    movl 160(%rsp), %eax
    xorl 188(%rsp), %eax
    rorxl $17, 212(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 172(%rsp), %ecx
    xorl %ecx, %eax
    xorl 200(%rsp), %eax
    movl %eax, 224(%rsp)
    /* sm3 round 41 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+164(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 164(%rsp), %r9d
    xorl 180(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 164(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[57] */
    movl 164(%rsp), %eax
    xorl 192(%rsp), %eax
    rorxl $17, 216(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 176(%rsp), %ecx
    xorl %ecx, %eax
    xorl 204(%rsp), %eax
    movl %eax, 228(%rsp)
    /* sm3 round 42 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+168(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 168(%rsp), %r9d
    xorl 184(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 168(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[58] */
    movl 168(%rsp), %eax
    xorl 196(%rsp), %eax
    rorxl $17, 220(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 180(%rsp), %ecx
    xorl %ecx, %eax
    xorl 208(%rsp), %eax
    movl %eax, 232(%rsp)
    /* sm3 round 43 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+172(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 172(%rsp), %r9d
    xorl 188(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 172(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[59] */
    movl 172(%rsp), %eax
    xorl 200(%rsp), %eax
    rorxl $17, 224(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 184(%rsp), %ecx
    xorl %ecx, %eax
    xorl 212(%rsp), %eax
    movl %eax, 236(%rsp)
    /* sm3 round 44 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+176(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 176(%rsp), %r9d
    xorl 192(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 176(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[60] */
    movl 176(%rsp), %eax
    xorl 204(%rsp), %eax
    rorxl $17, 228(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 188(%rsp), %ecx
    xorl %ecx, %eax
    xorl 216(%rsp), %eax
    movl %eax, 240(%rsp)
    /* sm3 round 45 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+180(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 180(%rsp), %r9d
    xorl 196(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 180(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[61] */
    movl 180(%rsp), %eax
    xorl 208(%rsp), %eax
    rorxl $17, 232(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 192(%rsp), %ecx
    xorl %ecx, %eax
    xorl 220(%rsp), %eax
    movl %eax, 244(%rsp)
    /* sm3 round 46 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+184(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 184(%rsp), %r9d
    xorl 200(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 184(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[62] */
    movl 184(%rsp), %eax
    xorl 212(%rsp), %eax
    rorxl $17, 236(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 196(%rsp), %ecx
    xorl %ecx, %eax
    xorl 224(%rsp), %eax
    movl %eax, 248(%rsp)
    /* sm3 round 47 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+188(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 188(%rsp), %r9d
    xorl 204(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 188(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[63] */
    movl 188(%rsp), %eax
    xorl 216(%rsp), %eax
    rorxl $17, 240(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 200(%rsp), %ecx
    xorl %ecx, %eax
    xorl 228(%rsp), %eax
    movl %eax, 252(%rsp)
    /* sm3 round 48 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+192(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 192(%rsp), %r9d
    xorl 208(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 192(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[64] */
    movl 192(%rsp), %eax
    xorl 220(%rsp), %eax
    rorxl $17, 244(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 204(%rsp), %ecx
    xorl %ecx, %eax
    xorl 232(%rsp), %eax
    movl %eax, 256(%rsp)
    /* sm3 round 49 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+196(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 196(%rsp), %r9d
    xorl 212(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 196(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[65] */
    movl 196(%rsp), %eax
    xorl 224(%rsp), %eax
    rorxl $17, 248(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 208(%rsp), %ecx
    xorl %ecx, %eax
    xorl 236(%rsp), %eax
    movl %eax, 260(%rsp)
    /* sm3 round 50 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+200(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 200(%rsp), %r9d
    xorl 216(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 200(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[66] */
    movl 200(%rsp), %eax
    xorl 228(%rsp), %eax
    rorxl $17, 252(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 212(%rsp), %ecx
    xorl %ecx, %eax
    xorl 240(%rsp), %eax
    movl %eax, 264(%rsp)
    /* sm3 round 51 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+204(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 204(%rsp), %r9d
    xorl 220(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 204(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* expand W[67] */
    movl 204(%rsp), %eax
    xorl 232(%rsp), %eax
    rorxl $17, 256(%rsp), %ecx
    xorl %ecx, %eax
    rorxl $17, %eax, %edx
    rorxl $9, %eax, %ecx
    xorl %edx, %eax
    xorl %ecx, %eax
    rorxl $25, 216(%rsp), %ecx
    xorl %ecx, %eax
    xorl 244(%rsp), %eax
    movl %eax, 268(%rsp)
    /* sm3 round 52 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+208(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 208(%rsp), %r9d
    xorl 224(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 208(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 53 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+212(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 212(%rsp), %r9d
    xorl 228(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 212(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 54 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+216(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 216(%rsp), %r9d
    xorl 232(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 216(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 55 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+220(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 220(%rsp), %r9d
    xorl 236(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 220(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 56 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+224(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 224(%rsp), %r9d
    xorl 240(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 224(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 57 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+228(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 228(%rsp), %r9d
    xorl 244(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 228(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 58 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+232(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 232(%rsp), %r9d
    xorl 248(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 232(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 59 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+236(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 236(%rsp), %r9d
    xorl 252(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 236(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 60 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+240(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 240(%rsp), %r9d
    xorl 256(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 240(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 61 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+244(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 244(%rsp), %r9d
    xorl 260(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 244(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 62 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+248(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 248(%rsp), %r9d
    xorl 264(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 248(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    /* sm3 round 63 */
    rorxl $20, %r12d, %eax
    movl %ebx, %ecx
    addl %eax, %ecx
    addl SM3_TJ+252(%rip), %ecx
    rorxl $25, %ecx, %ecx
    movl %ecx, %edx
    xorl %eax, %edx
    movl 252(%rsp), %r9d
    xorl 268(%rsp), %r9d
    movl %r12d, %r10d
    andl %r13d, %r10d
    movl %r12d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    movl %r13d, %eax
    andl %r14d, %eax
    orl %eax, %r10d
    addl %r15d, %r10d
    addl %edx, %r10d
    addl %r9d, %r10d
    movl %ebx, %r9d
    andl %ebp, %r9d
    movl %ebx, %eax
    notl %eax
    andl %esi, %eax
    orl %eax, %r9d
    addl %edi, %r9d
    addl %ecx, %r9d
    addl 252(%rsp), %r9d
    movl %r14d, %r15d
    rorxl $23, %r13d, %eax
    movl %eax, %r14d
    movl %r12d, %r13d
    movl %r10d, %r12d
    movl %esi, %edi
    rorxl $13, %ebp, %eax
    movl %eax, %esi
    movl %ebx, %ebp
    rorxl $23, %r9d, %eax
    rorxl $15, %r9d, %ecx
    xorl %eax, %r9d
    xorl %ecx, %r9d
    movl %r9d, %ebx
    xorl 272(%rsp), %r12d
    xorl 276(%rsp), %r13d
    xorl 280(%rsp), %r14d
    xorl 284(%rsp), %r15d
    xorl 288(%rsp), %ebx
    xorl 292(%rsp), %ebp
    xorl 296(%rsp), %esi
    xorl 300(%rsp), %edi
    addq $64, 312(%rsp)
    decq 320(%rsp)
    jnz .Lsm3_block
    movq 304(%rsp), %r8
    movl %r12d, 0(%r8)
    movl %r13d, 4(%r8)
    movl %r14d, 8(%r8)
    movl %r15d, 12(%r8)
    movl %ebx, 16(%r8)
    movl %ebp, 20(%r8)
    movl %esi, 24(%r8)
    movl %edi, 28(%r8)
.Lsm3_done:
#if defined(_WIN64) || defined(__CYGWIN__)
    addq $336, %rsp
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
    addq $336, %rsp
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
