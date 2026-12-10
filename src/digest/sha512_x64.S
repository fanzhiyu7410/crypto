/*
 * cryptolib SHA-512 x86-64 block transform (self-authored).
 * BMI2 RORX. Win64 (rcx,rdx,r8) / SysV (rdi,rsi,rdx).
 * void cl_sha512_blocks_asm(uint64_t state[8], const uint8_t *data, size_t n);
 */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)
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
    subq $672, %rsp
    movq %rcx, 640(%rsp)
    movq %rdx, 648(%rsp)
    movq %r8, 656(%rsp)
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
    subq $672, %rsp
    movq %rdi, 640(%rsp)
    movq %rsi, 648(%rsp)
    movq %rdx, 656(%rsp)
#endif
    cmpq $0, 656(%rsp)
    je .Lsha512_done
.Lsha512_block:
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
    movq 640(%rsp), %r8
    movq 0(%r8), %r12
    movq 8(%r8), %r13
    movq 16(%r8), %r14
    movq 24(%r8), %r15
    movq 32(%r8), %rbx
    movq 40(%r8), %rbp
    movq 48(%r8), %rsi
    movq 56(%r8), %rdi
    /* round 0 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0x428A2F98D728AE22, %rcx
    addq %rcx, %rax
    addq 0(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 1 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0x7137449123EF65CD, %rcx
    addq %rcx, %rax
    addq 8(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 2 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0xB5C0FBCFEC4D3B2F, %rcx
    addq %rcx, %rax
    addq 16(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 3 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0xE9B5DBA58189DBBC, %rcx
    addq %rcx, %rax
    addq 24(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 4 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x3956C25BF348B538, %rcx
    addq %rcx, %rax
    addq 32(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 5 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0x59F111F1B605D019, %rcx
    addq %rcx, %rax
    addq 40(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 6 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x923F82A4AF194F9B, %rcx
    addq %rcx, %rax
    addq 48(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 7 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0xAB1C5ED5DA6D8118, %rcx
    addq %rcx, %rax
    addq 56(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 8 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0xD807AA98A3030242, %rcx
    addq %rcx, %rax
    addq 64(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 9 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0x12835B0145706FBE, %rcx
    addq %rcx, %rax
    addq 72(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 10 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0x243185BE4EE4B28C, %rcx
    addq %rcx, %rax
    addq 80(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 11 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0x550C7DC3D5FFB4E2, %rcx
    addq %rcx, %rax
    addq 88(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 12 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x72BE5D74F27B896F, %rcx
    addq %rcx, %rax
    addq 96(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 13 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0x80DEB1FE3B1696B1, %rcx
    addq %rcx, %rax
    addq 104(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 14 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x9BDC06A725C71235, %rcx
    addq %rcx, %rax
    addq 112(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 15 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0xC19BF174CF692694, %rcx
    addq %rcx, %rax
    addq 120(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 16 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0xE49B69C19EF14AD2, %rcx
    addq %rcx, %rax
    addq 128(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 17 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0xEFBE4786384F25E3, %rcx
    addq %rcx, %rax
    addq 136(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 18 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0x0FC19DC68B8CD5B5, %rcx
    addq %rcx, %rax
    addq 144(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 19 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0x240CA1CC77AC9C65, %rcx
    addq %rcx, %rax
    addq 152(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 20 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x2DE92C6F592B0275, %rcx
    addq %rcx, %rax
    addq 160(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 21 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0x4A7484AA6EA6E483, %rcx
    addq %rcx, %rax
    addq 168(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 22 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x5CB0A9DCBD41FBD4, %rcx
    addq %rcx, %rax
    addq 176(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 23 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0x76F988DA831153B5, %rcx
    addq %rcx, %rax
    addq 184(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 24 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0x983E5152EE66DFAB, %rcx
    addq %rcx, %rax
    addq 192(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 25 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0xA831C66D2DB43210, %rcx
    addq %rcx, %rax
    addq 200(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 26 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0xB00327C898FB213F, %rcx
    addq %rcx, %rax
    addq 208(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 27 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0xBF597FC7BEEF0EE4, %rcx
    addq %rcx, %rax
    addq 216(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 28 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0xC6E00BF33DA88FC2, %rcx
    addq %rcx, %rax
    addq 224(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 29 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0xD5A79147930AA725, %rcx
    addq %rcx, %rax
    addq 232(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 30 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x06CA6351E003826F, %rcx
    addq %rcx, %rax
    addq 240(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 31 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0x142929670A0E6E70, %rcx
    addq %rcx, %rax
    addq 248(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 32 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0x27B70A8546D22FFC, %rcx
    addq %rcx, %rax
    addq 256(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 33 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0x2E1B21385C26C926, %rcx
    addq %rcx, %rax
    addq 264(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 34 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0x4D2C6DFC5AC42AED, %rcx
    addq %rcx, %rax
    addq 272(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 35 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0x53380D139D95B3DF, %rcx
    addq %rcx, %rax
    addq 280(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 36 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x650A73548BAF63DE, %rcx
    addq %rcx, %rax
    addq 288(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 37 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0x766A0ABB3C77B2A8, %rcx
    addq %rcx, %rax
    addq 296(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 38 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x81C2C92E47EDAEE6, %rcx
    addq %rcx, %rax
    addq 304(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 39 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0x92722C851482353B, %rcx
    addq %rcx, %rax
    addq 312(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 40 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0xA2BFE8A14CF10364, %rcx
    addq %rcx, %rax
    addq 320(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 41 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0xA81A664BBC423001, %rcx
    addq %rcx, %rax
    addq 328(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 42 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0xC24B8B70D0F89791, %rcx
    addq %rcx, %rax
    addq 336(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 43 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0xC76C51A30654BE30, %rcx
    addq %rcx, %rax
    addq 344(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 44 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0xD192E819D6EF5218, %rcx
    addq %rcx, %rax
    addq 352(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 45 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0xD69906245565A910, %rcx
    addq %rcx, %rax
    addq 360(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 46 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0xF40E35855771202A, %rcx
    addq %rcx, %rax
    addq 368(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 47 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0x106AA07032BBD1B8, %rcx
    addq %rcx, %rax
    addq 376(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 48 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0x19A4C116B8D2D0C8, %rcx
    addq %rcx, %rax
    addq 384(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 49 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0x1E376C085141AB53, %rcx
    addq %rcx, %rax
    addq 392(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 50 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0x2748774CDF8EEB99, %rcx
    addq %rcx, %rax
    addq 400(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 51 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0x34B0BCB5E19B48A8, %rcx
    addq %rcx, %rax
    addq 408(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 52 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x391C0CB3C5C95A63, %rcx
    addq %rcx, %rax
    addq 416(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 53 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0x4ED8AA4AE3418ACB, %rcx
    addq %rcx, %rax
    addq 424(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 54 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x5B9CCA4F7763E373, %rcx
    addq %rcx, %rax
    addq 432(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 55 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0x682E6FF3D6B2B8A3, %rcx
    addq %rcx, %rax
    addq 440(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 56 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0x748F82EE5DEFB2FC, %rcx
    addq %rcx, %rax
    addq 448(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 57 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0x78A5636F43172F60, %rcx
    addq %rcx, %rax
    addq 456(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 58 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0x84C87814A1F0AB72, %rcx
    addq %rcx, %rax
    addq 464(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 59 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0x8CC702081A6439EC, %rcx
    addq %rcx, %rax
    addq 472(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 60 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x90BEFFFA23631E28, %rcx
    addq %rcx, %rax
    addq 480(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 61 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0xA4506CEBDE82BDE9, %rcx
    addq %rcx, %rax
    addq 488(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 62 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0xBEF9A3F7B2C67915, %rcx
    addq %rcx, %rax
    addq 496(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 63 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0xC67178F2E372532B, %rcx
    addq %rcx, %rax
    addq 504(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 64 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0xCA273ECEEA26619C, %rcx
    addq %rcx, %rax
    addq 512(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 65 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0xD186B8C721C0C207, %rcx
    addq %rcx, %rax
    addq 520(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 66 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0xEADA7DD6CDE0EB1E, %rcx
    addq %rcx, %rax
    addq 528(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 67 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0xF57D4F7FEE6ED178, %rcx
    addq %rcx, %rax
    addq 536(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 68 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x06F067AA72176FBA, %rcx
    addq %rcx, %rax
    addq 544(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 69 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0x0A637DC5A2C898A6, %rcx
    addq %rcx, %rax
    addq 552(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 70 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x113F9804BEF90DAE, %rcx
    addq %rcx, %rax
    addq 560(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 71 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0x1B710B35131C471B, %rcx
    addq %rcx, %rax
    addq 568(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
    /* round 72 */
    rorxq $14, %rbx, %rax
    rorxq $18, %rbx, %rcx
    rorxq $41, %rbx, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbx, %rcx
    andq %rbp, %rcx
    movq %rbx, %rdx
    notq %rdx
    andq %rsi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rdi, %rax
    movabsq $0x28DB77F523047D84, %rcx
    addq %rcx, %rax
    addq 576(%rsp), %rax
    rorxq $28, %r12, %rcx
    rorxq $34, %r12, %rdx
    rorxq $39, %r12, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r12, %rdx
    andq %r13, %rdx
    movq %r12, %r9
    andq %r14, %r9
    movq %r13, %r10
    andq %r14, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r15
    addq %rcx, %rax
    movq %rax, %rdi
    /* round 73 */
    rorxq $14, %r15, %rax
    rorxq $18, %r15, %rcx
    rorxq $41, %r15, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r15, %rcx
    andq %rbx, %rcx
    movq %r15, %rdx
    notq %rdx
    andq %rbp, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rsi, %rax
    movabsq $0x32CAAB7B40C72493, %rcx
    addq %rcx, %rax
    addq 584(%rsp), %rax
    rorxq $28, %rdi, %rcx
    rorxq $34, %rdi, %rdx
    rorxq $39, %rdi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rdi, %rdx
    andq %r12, %rdx
    movq %rdi, %r9
    andq %r13, %r9
    movq %r12, %r10
    andq %r13, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r14
    addq %rcx, %rax
    movq %rax, %rsi
    /* round 74 */
    rorxq $14, %r14, %rax
    rorxq $18, %r14, %rcx
    rorxq $41, %r14, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r14, %rcx
    andq %r15, %rcx
    movq %r14, %rdx
    notq %rdx
    andq %rbx, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbp, %rax
    movabsq $0x3C9EBE0A15C9BEBC, %rcx
    addq %rcx, %rax
    addq 592(%rsp), %rax
    rorxq $28, %rsi, %rcx
    rorxq $34, %rsi, %rdx
    rorxq $39, %rsi, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rsi, %rdx
    andq %rdi, %rdx
    movq %rsi, %r9
    andq %r12, %r9
    movq %rdi, %r10
    andq %r12, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r13
    addq %rcx, %rax
    movq %rax, %rbp
    /* round 75 */
    rorxq $14, %r13, %rax
    rorxq $18, %r13, %rcx
    rorxq $41, %r13, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r13, %rcx
    andq %r14, %rcx
    movq %r13, %rdx
    notq %rdx
    andq %r15, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %rbx, %rax
    movabsq $0x431D67C49C100D4C, %rcx
    addq %rcx, %rax
    addq 600(%rsp), %rax
    rorxq $28, %rbp, %rcx
    rorxq $34, %rbp, %rdx
    rorxq $39, %rbp, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbp, %rdx
    andq %rsi, %rdx
    movq %rbp, %r9
    andq %rdi, %r9
    movq %rsi, %r10
    andq %rdi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %r12
    addq %rcx, %rax
    movq %rax, %rbx
    /* round 76 */
    rorxq $14, %r12, %rax
    rorxq $18, %r12, %rcx
    rorxq $41, %r12, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %r12, %rcx
    andq %r13, %rcx
    movq %r12, %rdx
    notq %rdx
    andq %r14, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r15, %rax
    movabsq $0x4CC5D4BECB3E42B6, %rcx
    addq %rcx, %rax
    addq 608(%rsp), %rax
    rorxq $28, %rbx, %rcx
    rorxq $34, %rbx, %rdx
    rorxq $39, %rbx, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %rbx, %rdx
    andq %rbp, %rdx
    movq %rbx, %r9
    andq %rsi, %r9
    movq %rbp, %r10
    andq %rsi, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rdi
    addq %rcx, %rax
    movq %rax, %r15
    /* round 77 */
    rorxq $14, %rdi, %rax
    rorxq $18, %rdi, %rcx
    rorxq $41, %rdi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rdi, %rcx
    andq %r12, %rcx
    movq %rdi, %rdx
    notq %rdx
    andq %r13, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r14, %rax
    movabsq $0x597F299CFC657E2A, %rcx
    addq %rcx, %rax
    addq 616(%rsp), %rax
    rorxq $28, %r15, %rcx
    rorxq $34, %r15, %rdx
    rorxq $39, %r15, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r15, %rdx
    andq %rbx, %rdx
    movq %r15, %r9
    andq %rbp, %r9
    movq %rbx, %r10
    andq %rbp, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rsi
    addq %rcx, %rax
    movq %rax, %r14
    /* round 78 */
    rorxq $14, %rsi, %rax
    rorxq $18, %rsi, %rcx
    rorxq $41, %rsi, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rsi, %rcx
    andq %rdi, %rcx
    movq %rsi, %rdx
    notq %rdx
    andq %r12, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r13, %rax
    movabsq $0x5FCB6FAB3AD6FAEC, %rcx
    addq %rcx, %rax
    addq 624(%rsp), %rax
    rorxq $28, %r14, %rcx
    rorxq $34, %r14, %rdx
    rorxq $39, %r14, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r14, %rdx
    andq %r15, %rdx
    movq %r14, %r9
    andq %rbx, %r9
    movq %r15, %r10
    andq %rbx, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbp
    addq %rcx, %rax
    movq %rax, %r13
    /* round 79 */
    rorxq $14, %rbp, %rax
    rorxq $18, %rbp, %rcx
    rorxq $41, %rbp, %rdx
    xorq %rcx, %rax
    xorq %rdx, %rax
    movq %rbp, %rcx
    andq %rsi, %rcx
    movq %rbp, %rdx
    notq %rdx
    andq %rdi, %rdx
    xorq %rdx, %rcx
    addq %rcx, %rax
    addq %r12, %rax
    movabsq $0x6C44198C4A475817, %rcx
    addq %rcx, %rax
    addq 632(%rsp), %rax
    rorxq $28, %r13, %rcx
    rorxq $34, %r13, %rdx
    rorxq $39, %r13, %r9
    xorq %rdx, %rcx
    xorq %r9, %rcx
    movq %r13, %rdx
    andq %r14, %rdx
    movq %r13, %r9
    andq %r15, %r9
    movq %r14, %r10
    andq %r15, %r10
    xorq %r9, %rdx
    xorq %r10, %rdx
    addq %rdx, %rcx
    addq %rax, %rbx
    addq %rcx, %rax
    movq %rax, %r12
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
    jnz .Lsha512_block
.Lsha512_done:
#if defined(_WIN64) || defined(__CYGWIN__)
    addq $672, %rsp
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
    addq $672, %rsp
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
