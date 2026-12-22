/*
 * X25519 Montgomery 阶梯，域用 4×64 位。
 * x86_64：乘/平方是 MULX+ADX 汇编（2^256 ≡ 38）。乘法把 b[2]/b[3] 留在 r14/r15，
 * 只有 a[3]*b[2] 才从栈上取 b[2]。平方先把四肢装进寄存器。
 * aarch64 等其余 64 位平台：见文件后半的可移植 C 实现（__int128 + umulh）。
 * 阶梯和求逆共用一帧栈，乘/平方不再每次 push/pop。
 * 求逆是 z^(2^255-21)：254 次平方 + 11 次乘法。
 * 不变量：每步之后元素 < 2^256，且与数学值模 (2^255-19) 同余。
 */
#include "curve25519/x25519_fe64.h"

#include "common/cpu.h"
#include "common/mem.h"

#include <string.h>

/* CRYPTOLIB_FE64_FORCE_C：宿主机差分用，强制走下方可移植 C 实现（跳过 x86 汇编） */
#if !defined(CRYPTOLIB_FE64_FORCE_C) && \
    (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))

/*
 * 进入阶梯/求逆时压一次 rbx/rbp，再留 48 字节：
 *   0  b[2] 临时（乘法中途才写）
 *   8  结果指针
 *   16 域基址（乘法里 rbp 被 b[0] 占用，平方里被 a[2] 占用，做完再装回来）
 *   24 标量指针（阶梯）
 *   32 位下标（阶梯）或平方计数（求逆）
 *   40 运行位 swap（阶梯，0 或 1）
 * 平方占用 rcx，求逆的平方计数放在 32(%rsp)。
 */
#define FE_FRAME_ENTER()                                                       \
    "leaq -128(%%rsp), %%rsp\n\t" /* 跳过 SysV red zone */                      \
    "pushq %%rbx\n\t"                                                          \
    "pushq %%rbp\n\t"                                                          \
    "subq $48, %%rsp\n\t"

#define FE_FRAME_LEAVE()                                                       \
    "addq $48, %%rsp\n\t"                                                      \
    "popq %%rbp\n\t"                                                           \
    "popq %%rbx\n\t"                                                           \
    "leaq 128(%%rsp), %%rsp\n\t"

#define FE_SET_BASE_FROM_RSI()                                                 \
    "movq %%rsi, %%rbp\n\t"                                                    \
    "movq %%rbp, 16(%%rsp)\n\t"

#define FE_RESTORE_BASE()                                                      \
    "movq 16(%%rsp), %%rbp\n\t"

/*
 * 512 -> 256 位。第一次折叠后余量 r12 < 39，再乘 38 加回；若这次加法越过
 * 2^256，剩余值 < 39*38，高三肢全 0，最后补的 38 只落在最低肢，不必再传进位。
 */
#define FE_REDUCE()                                                            \
    "movl $38, %%edx\n\t"                                                      \
    "xorl %%edi, %%edi\n\t"                                                    \
    "mulxq %%r12, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r8\n\t"                                                    \
    "adoxq %%rbx, %%r9\n\t"                                                    \
    "mulxq %%r13, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r9\n\t"                                                    \
    "adoxq %%rbx, %%r10\n\t"                                                   \
    "mulxq %%r14, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r10\n\t"                                                   \
    "adoxq %%rbx, %%r11\n\t"                                                   \
    "mulxq %%r15, %%rax, %%r12\n\t"                                            \
    "adcxq %%rax, %%r11\n\t"                                                   \
    "adoxq %%rdi, %%r12\n\t"                                                   \
    "adcxq %%rdi, %%r12\n\t"                                                   \
    "imulq %%rdx, %%r12\n\t"                                                   \
    "addq %%r12, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"                                                       \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "andq $38, %%rax\n\t"                                                      \
    "addq %%rax, %%r8\n\t"

#define FE_STORE()                                                             \
    "movq 8(%%rsp), %%rdi\n\t"                                                 \
    "movq %%r8, 0(%%rdi)\n\t"                                                  \
    "movq %%r9, 8(%%rdi)\n\t"                                                  \
    "movq %%r10, 16(%%rdi)\n\t"                                                \
    "movq %%r11, 24(%%rdi)\n\t"

/* dst = aa * bb。三者按 rbp 偏移给出，允许 dst 与 aa 或 bb 重叠。
 * b[0]、b[1]、b[2]、b[3] 分别在 rbp、rcx、r14、r15。
 * a[2]*b[3] 要用 r14 当高位累加器，所以提前把 b[2] 放到 0(%rsp)，
 * 只有 a[3]*b[2] 这一次 mulx 读内存。
 */
#define FE_MUL(dst, aa, bb)                                                    \
    "movq %%rbp, %%rax\n\t"                                                    \
    "leaq " #dst "(%%rax), %%r8\n\t"                                           \
    "movq %%r8, 8(%%rsp)\n\t"                                                  \
    "leaq " #aa "(%%rax), %%rsi\n\t"                                           \
    "movq " #bb "+0(%%rax), %%rbp\n\t"                                         \
    "movq " #bb "+8(%%rax), %%rcx\n\t"                                         \
    "movq " #bb "+16(%%rax), %%r14\n\t"                                        \
    "movq " #bb "+24(%%rax), %%r15\n\t"                                        \
    "movq 0(%%rsi), %%rdx\n\t"                                                 \
    "mulxq %%rbp, %%r8, %%rax\n\t"                                             \
    "xorl %%edi, %%edi\n\t"                                                    \
    "mulxq %%rcx, %%r9, %%rbx\n\t"                                             \
    "adcxq %%rax, %%r9\n\t"                                                    \
    "mulxq %%r14, %%r10, %%rax\n\t"                                            \
    "adcxq %%rbx, %%r10\n\t"                                                   \
    "mulxq %%r15, %%r11, %%r12\n\t"                                            \
    "movq 8(%%rsi), %%rdx\n\t"                                                 \
    "adcxq %%rax, %%r11\n\t"                                                   \
    "movq %%r14, 0(%%rsp)\n\t"                                                 \
    "adcxq %%rdi, %%r12\n\t"                                                   \
    "mulxq %%rbp, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r9\n\t"                                                    \
    "adcxq %%rbx, %%r10\n\t"                                                   \
    "mulxq %%rcx, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r10\n\t"                                                   \
    "adcxq %%rbx, %%r11\n\t"                                                   \
    "mulxq %%r14, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rbx, %%r12\n\t"                                                   \
    "mulxq %%r15, %%rax, %%r13\n\t"                                            \
    "movq 16(%%rsi), %%rdx\n\t"                                                \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%rdi, %%r13\n\t"                                                   \
    "adoxq %%rdi, %%r13\n\t"                                                   \
    "mulxq %%rbp, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r10\n\t"                                                   \
    "adoxq %%rbx, %%r11\n\t"                                                   \
    "mulxq %%rcx, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r11\n\t"                                                   \
    "adoxq %%rbx, %%r12\n\t"                                                   \
    "mulxq %%r14, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r12\n\t"                                                   \
    "adoxq %%rbx, %%r13\n\t"                                                   \
    "mulxq %%r15, %%rax, %%r14\n\t"                                            \
    "movq 24(%%rsi), %%rdx\n\t"                                                \
    "adcxq %%rax, %%r13\n\t"                                                   \
    "adoxq %%rdi, %%r14\n\t"                                                   \
    "adcxq %%rdi, %%r14\n\t"                                                   \
    "mulxq %%rbp, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rbx, %%r12\n\t"                                                   \
    "mulxq %%rcx, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%rbx, %%r13\n\t"                                                   \
    "mulxq 0(%%rsp), %%rax, %%rbx\n\t"                                         \
    "adoxq %%rax, %%r13\n\t"                                                   \
    "adcxq %%rbx, %%r14\n\t"                                                   \
    "mulxq %%r15, %%rax, %%r15\n\t"                                            \
    "movl $38, %%edx\n\t"                                                      \
    "adoxq %%rax, %%r14\n\t"                                                   \
    "adcxq %%rdi, %%r15\n\t"                                                   \
    "adoxq %%rdi, %%r15\n\t" FE_REDUCE() FE_STORE() FE_RESTORE_BASE()

/* 四肢先装进 rdx/rcx/rbp/rsi，后面的 mulx 不再读内存。rbp 让给 a[2]，结束时装回基址。 */
#define FE_SQR(dst, src)                                                       \
    "leaq " #src "(%%rbp), %%rsi\n\t"                                          \
    "leaq " #dst "(%%rbp), %%r8\n\t"                                           \
    "movq %%r8, 8(%%rsp)\n\t"                                                  \
    "movq 0(%%rsi), %%rdx\n\t"                                                 \
    "movq 8(%%rsi), %%rcx\n\t"                                                 \
    "movq 16(%%rsi), %%rbp\n\t"                                                \
    "movq 24(%%rsi), %%rsi\n\t"                                                \
    "mulxq %%rdx, %%r8, %%r15\n\t"                                             \
    "mulxq %%rcx, %%r9, %%rax\n\t"                                             \
    "xorl %%edi, %%edi\n\t"                                                    \
    "mulxq %%rbp, %%r10, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r10\n\t"                                                   \
    "mulxq %%rsi, %%r11, %%r12\n\t"                                            \
    "movq %%rcx, %%rdx\n\t"                                                    \
    "adcxq %%rbx, %%r11\n\t"                                                   \
    "adcxq %%rdi, %%r12\n\t"                                                   \
    "mulxq %%rbp, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rbx, %%r12\n\t"                                                   \
    "mulxq %%rsi, %%rax, %%r13\n\t"                                            \
    "movq %%rbp, %%rdx\n\t"                                                    \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%rdi, %%r13\n\t"                                                   \
    "mulxq %%rsi, %%rax, %%r14\n\t"                                            \
    "movq %%rcx, %%rdx\n\t"                                                    \
    "adoxq %%rax, %%r13\n\t"                                                   \
    "adcxq %%rdi, %%r14\n\t"                                                   \
    "adoxq %%rdi, %%r14\n\t"                                                   \
    "adcxq %%r9, %%r9\n\t"                                                     \
    "adoxq %%r15, %%r9\n\t"                                                    \
    "adcxq %%r10, %%r10\n\t"                                                   \
    "mulxq %%rdx, %%rax, %%rbx\n\t"                                            \
    "movq %%rbp, %%rdx\n\t"                                                    \
    "adcxq %%r11, %%r11\n\t"                                                   \
    "adoxq %%rax, %%r10\n\t"                                                   \
    "adcxq %%r12, %%r12\n\t"                                                   \
    "adoxq %%rbx, %%r11\n\t"                                                   \
    "mulxq %%rdx, %%rax, %%rbx\n\t"                                            \
    "movq %%rsi, %%rdx\n\t"                                                    \
    "adcxq %%r13, %%r13\n\t"                                                   \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%r14, %%r14\n\t"                                                   \
    "adoxq %%rbx, %%r13\n\t"                                                   \
    "mulxq %%rdx, %%rax, %%r15\n\t"                                            \
    "movl $38, %%edx\n\t"                                                      \
    "adoxq %%rax, %%r14\n\t"                                                   \
    "adcxq %%rdi, %%r15\n\t"                                                   \
    "adoxq %%rdi, %%r15\n\t" FE_REDUCE() FE_STORE() FE_RESTORE_BASE()

/* 两数都 < 2^256，和 < 2^257。进位就加 38（2^256 ≡ 38）。
 * 这 38 若再进位出去，高三肢已经是 0、最低肢 < 38，第二次只加在最低肢。
 */
#define FE_ADD(dst, p, q)                                                      \
    "movq " #p "+0(%%rbp), %%r8\n\t"                                           \
    "movq " #p "+8(%%rbp), %%r9\n\t"                                           \
    "movq " #p "+16(%%rbp), %%r10\n\t"                                         \
    "movq " #p "+24(%%rbp), %%r11\n\t"                                         \
    "addq " #q "+0(%%rbp), %%r8\n\t"                                           \
    "adcq " #q "+8(%%rbp), %%r9\n\t"                                           \
    "adcq " #q "+16(%%rbp), %%r10\n\t"                                         \
    "adcq " #q "+24(%%rbp), %%r11\n\t"                                         \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "andq $38, %%rax\n\t"                                                      \
    "addq %%rax, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "movq %%r9, " #dst "+8(%%rbp)\n\t"                                         \
    "adcq $0, %%r11\n\t"                                                       \
    "movq %%r10, " #dst "+16(%%rbp)\n\t"                                       \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "movq %%r11, " #dst "+24(%%rbp)\n\t"                                       \
    "andq $38, %%rax\n\t"                                                      \
    "addq %%rax, %%r8\n\t"                                                     \
    "movq %%r8, " #dst "+0(%%rbp)\n\t"

/* 直接减。借位说明差是负的，从回绕值里减 38（2^256 ≡ 38）。
 * 再借位时最低肢靠近 2^64，减 38 不会再往上借，只改最低肢。
 */
#define FE_SUB(dst, p, q)                                                      \
    "movq " #p "+0(%%rbp), %%r8\n\t"                                           \
    "movq " #p "+8(%%rbp), %%r9\n\t"                                           \
    "movq " #p "+16(%%rbp), %%r10\n\t"                                         \
    "movq " #p "+24(%%rbp), %%r11\n\t"                                         \
    "subq " #q "+0(%%rbp), %%r8\n\t"                                           \
    "sbbq " #q "+8(%%rbp), %%r9\n\t"                                           \
    "sbbq " #q "+16(%%rbp), %%r10\n\t"                                         \
    "sbbq " #q "+24(%%rbp), %%r11\n\t"                                         \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "andq $38, %%rax\n\t"                                                      \
    "subq %%rax, %%r8\n\t"                                                     \
    "sbbq $0, %%r9\n\t"                                                        \
    "sbbq $0, %%r10\n\t"                                                       \
    "movq %%r9, " #dst "+8(%%rbp)\n\t"                                         \
    "sbbq $0, %%r11\n\t"                                                       \
    "movq %%r10, " #dst "+16(%%rbp)\n\t"                                       \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "movq %%r11, " #dst "+24(%%rbp)\n\t"                                       \
    "andq $38, %%rax\n\t"                                                      \
    "subq %%rax, %%r8\n\t"                                                     \
    "movq %%r8, " #dst "+0(%%rbp)\n\t"

#define FE_MUL121665(dst, src)                                                 \
    "movq $121665, %%rdx\n\t"                                                  \
    "xorl %%edi, %%edi\n\t"                                                    \
    "mulxq " #src "+0(%%rbp), %%r8, %%rax\n\t"                                 \
    "mulxq " #src "+8(%%rbp), %%r9, %%rcx\n\t"                                 \
    "adcxq %%rax, %%r9\n\t"                                                    \
    "mulxq " #src "+16(%%rbp), %%r10, %%rax\n\t"                               \
    "adcxq %%rcx, %%r10\n\t"                                                   \
    "mulxq " #src "+24(%%rbp), %%r11, %%rcx\n\t"                               \
    "adcxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rdi, %%rcx\n\t"                                                   \
    "imulq $38, %%rcx, %%rcx\n\t"                                              \
    "addq %%rcx, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"                                                       \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "andq $38, %%rax\n\t"                                                      \
    "addq %%rax, %%r8\n\t"                                                     \
    "movq %%r8, " #dst "+0(%%rbp)\n\t"                                         \
    "movq %%r9, " #dst "+8(%%rbp)\n\t"                                         \
    "movq %%r10, " #dst "+16(%%rbp)\n\t"                                       \
    "movq %%r11, " #dst "+24(%%rbp)\n\t"

#define FE_COPY(dst, src)                                                      \
    "movups " #src "+0(%%rbp), %%xmm0\n\t"                                     \
    "movups " #src "+16(%%rbp), %%xmm1\n\t"                                    \
    "movups %%xmm0, " #dst "+0(%%rbp)\n\t"                                     \
    "movups %%xmm1, " #dst "+16(%%rbp)\n\t"

/* rdx 是掩码（0 或全 1）。 */
#define FE_CSWAP(p, q)                                                         \
    "movq " #p "+0(%%rbp), %%rax\n\t"                                          \
    "xorq " #q "+0(%%rbp), %%rax\n\t"                                          \
    "andq %%rdx, %%rax\n\t"                                                    \
    "xorq %%rax, " #p "+0(%%rbp)\n\t"                                          \
    "xorq %%rax, " #q "+0(%%rbp)\n\t"                                          \
    "movq " #p "+8(%%rbp), %%rax\n\t"                                          \
    "xorq " #q "+8(%%rbp), %%rax\n\t"                                          \
    "andq %%rdx, %%rax\n\t"                                                    \
    "xorq %%rax, " #p "+8(%%rbp)\n\t"                                          \
    "xorq %%rax, " #q "+8(%%rbp)\n\t"                                          \
    "movq " #p "+16(%%rbp), %%rax\n\t"                                         \
    "xorq " #q "+16(%%rbp), %%rax\n\t"                                         \
    "andq %%rdx, %%rax\n\t"                                                    \
    "xorq %%rax, " #p "+16(%%rbp)\n\t"                                         \
    "xorq %%rax, " #q "+16(%%rbp)\n\t"                                         \
    "movq " #p "+24(%%rbp), %%rax\n\t"                                         \
    "xorq " #q "+24(%%rbp), %%rax\n\t"                                         \
    "andq %%rdx, %%rax\n\t"                                                    \
    "xorq %%rax, " #p "+24(%%rbp)\n\t"                                         \
    "xorq %%rax, " #q "+24(%%rbp)\n\t"

/* 读出 32(%rsp) 指向的那一位。swap ^= bit，掩码放进 rdx，然后 swap = bit。 */
#define FE_MASK_SWAP()                                                         \
    "movl 32(%%rsp), %%ecx\n\t"                                                \
    "movl %%ecx, %%eax\n\t"                                                    \
    "shrl $3, %%eax\n\t"                                                       \
    "movq 24(%%rsp), %%rbx\n\t"                                                \
    "movzbl (%%rbx,%%rax), %%eax\n\t"                                          \
    "andl $7, %%ecx\n\t"                                                       \
    "shrl %%cl, %%eax\n\t"                                                     \
    "andl $1, %%eax\n\t"                                                       \
    "movl 40(%%rsp), %%edx\n\t"                                                \
    "xorl %%eax, %%edx\n\t"                                                    \
    "movl %%eax, 40(%%rsp)\n\t"                                                \
    "negq %%rdx\n\t"

/* 循环结束后按最终 swap 再交换一次。钳位后 bit0 = 0，这次是空操作。 */
#define FE_FINAL_CSWAP()                                                       \
    "movl 40(%%rsp), %%eax\n\t"                                                \
    "negq %%rax\n\t"                                                           \
    "movq %%rax, %%rdx\n\t"                                                    \
    FE_CSWAP(0, 32)                                                            \
    FE_CSWAP(64, 96)

/* 汇编几乎占满通用寄存器，输入必须固定在 rsi/rdi：用 "r" 时 GCC 在 rbp 被
 * 帧指针或栈保护占用的情况下会分配失败。二者都会被改写，故为读写操作数。 */
#define FE_CLOBBER                                                             \
    "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", \
        "r14", "r15", "xmm0", "xmm1", "cc", "memory"

int x25519_fe64_available(void)
{
    uint32_t f = cl_cpu_features();
    return ((f & CL_CPU_BMI2) && (f & CL_CPU_ADX)) ? 1 : 0;
}

static uint64_t load_le64(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static void store_le64(uint8_t *p, uint64_t v)
{
    memcpy(p, &v, 8);
}

__extension__ typedef unsigned __int128 fe64_u128;

static uint64_t sub_limb(uint64_t *d, uint64_t a, uint64_t b, uint64_t br)
{
    fe64_u128 t = (fe64_u128)a - b - br;
    *d = (uint64_t)t;
    /* 高 64 位要么是 0，要么全 1，最低位就是借位。 */
    return (uint64_t)(t >> 64) & 1u;
}

static void fe64_frombytes(uint64_t r[4], const uint8_t s[32])
{
    r[0] = load_le64(s);
    r[1] = load_le64(s + 8);
    r[2] = load_le64(s + 16);
    r[3] = load_le64(s + 24) & 0x7fffffffffffffffULL;
}

/* 条件减 p，最多两次（元素 < 2^256 < 3p）。 */
static void fe64_tobytes(uint8_t s[32], const uint64_t a[4])
{
    uint64_t r0 = a[0], r1 = a[1], r2 = a[2], r3 = a[3];
    int pass;

    for (pass = 0; pass < 2; pass++) {
        uint64_t d0, d1, d2, d3, br, mask;

        br = sub_limb(&d0, r0, 0xFFFFFFFFFFFFFFEDULL, 0);
        br = sub_limb(&d1, r1, 0xFFFFFFFFFFFFFFFFULL, br);
        br = sub_limb(&d2, r2, 0xFFFFFFFFFFFFFFFFULL, br);
        br = sub_limb(&d3, r3, 0x7FFFFFFFFFFFFFFFULL, br);
        mask = (uint64_t)br - 1u;
        r0 ^= (r0 ^ d0) & mask;
        r1 ^= (r1 ^ d1) & mask;
        r2 ^= (r2 ^ d2) & mask;
        r3 ^= (r3 ^ d3) & mask;
    }

    store_le64(s, r0);
    store_le64(s + 8, r1);
    store_le64(s + 16, r2);
    store_le64(s + 24, r3);
}

/* 布局：z, a, b, c, t, r 各 32 字节。 */
static void fe64_inv(uint64_t o[4], const uint64_t in[4])
{
    struct {
        uint64_t z[4];
        uint64_t a[4];
        uint64_t b[4];
        uint64_t c[4];
        uint64_t t[4];
        uint64_t r[4];
    } w;
    void *pw = &w;

    memcpy(w.z, in, 32);
    __asm__ volatile(
        FE_FRAME_ENTER()
        FE_SET_BASE_FROM_RSI()
        /* 偏移：z=0 a=32 b=64 c=96 t=128 r=160。指数链见 donna crecip。
         * 平方要占用 rcx，计数放在 32(%rsp)。
         */
        FE_SQR(32, 0)             /* a = z^2 */
        FE_SQR(128, 32)           /* t = z^4 */
        FE_SQR(128, 128)          /* t = z^8 */
        FE_MUL(64, 128, 0)        /* b = z^9 */
        FE_MUL(32, 64, 32)        /* a = z^11 */
        FE_SQR(128, 32)           /* t = z^22 */
        FE_MUL(64, 128, 64)       /* b = z^31 */
        FE_SQR(128, 64)           /* 5 次平方，得到 2^10-1 的底 */
        "movl $4, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(64, 128, 64)       /* b = 2^10-1 */
        FE_SQR(128, 64)
        "movl $9, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(96, 128, 64)       /* c = 2^20-1 */
        FE_SQR(128, 96)
        "movl $19, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(128, 128, 96)      /* t = 2^40-1 */
        "movl $10, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(64, 128, 64)       /* b = 2^50-1 */
        FE_SQR(128, 64)
        "movl $49, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(96, 128, 64)       /* c = 2^100-1 */
        FE_SQR(128, 96)
        "movl $99, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(128, 128, 96)      /* t = 2^200-1 */
        "movl $50, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(128, 128, 64)      /* t = 2^250-1 */
        "movl $5, 32(%%rsp)\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl 32(%%rsp)\n\t"
        "jnz 1b\n\t"
        FE_MUL(160, 128, 32)      /* r = z^(2^255-21) */
        FE_FRAME_LEAVE()
        : "+S"(pw)
        :
        : "rdi", FE_CLOBBER);
    memcpy(o, w.r, 32);
    cl_secure_zero(&w, sizeof(w));
}

void x25519_scalarmult_fe64(uint8_t q[32], const uint8_t n[32],
                            const uint8_t p[32])
{
    /* a b c d e f x，各 32 字节，偏移 0,32,64,96,128,160,192。 */
    struct {
        uint64_t a[4];
        uint64_t b[4];
        uint64_t c[4];
        uint64_t d[4];
        uint64_t e[4];
        uint64_t f[4];
        uint64_t x[4];
    } w;
    uint8_t z[32];
    void *pw = &w;
    const uint8_t *pz = z;

    memset(&w, 0, sizeof(w));
    memcpy(z, n, 32);
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;

    fe64_frombytes(w.x, p);
    memcpy(w.b, w.x, 32);
    w.a[0] = 1;
    w.d[0] = 1;

    __asm__ volatile(
        FE_FRAME_ENTER()
        FE_SET_BASE_FROM_RSI()
        "movq %%rdi, 24(%%rsp)\n\t"
        "movl $254, 32(%%rsp)\n\t"
        "movl $0, 40(%%rsp)\n\t"
        ".p2align 4\n\t"
        /* 偏移：a=0 b=32 c=64 d=96 e=128 f=160 x=192。
         * 每轮只按 swap ^= bit 交换一次 (a,b) 和 (c,d)。
         */
        "1:\n\t"
        FE_MASK_SWAP()
        FE_CSWAP(0, 32)
        FE_CSWAP(64, 96)
        FE_ADD(128, 0, 64)        /* e = a+c */
        FE_SUB(0, 0, 64)          /* a = a-c */
        FE_ADD(64, 32, 96)        /* c = b+d */
        FE_SUB(32, 32, 96)        /* b = b-d */
        FE_SQR(96, 128)           /* d = e^2 */
        FE_SQR(160, 0)            /* f = a^2 */
        FE_MUL(0, 64, 0)          /* a = c*a */
        FE_MUL(64, 32, 128)       /* c = b*e */
        FE_ADD(128, 0, 64)        /* e = a+c */
        FE_SUB(0, 0, 64)          /* a = a-c */
        /* 以下按“互不依赖的乘法相邻”排序，让乱序窗口同时推进两条链 */
        FE_SQR(32, 0)             /* b = a^2 */
        FE_SQR(128, 128)          /* e = e^2，即新的 b */
        FE_SUB(64, 96, 160)       /* c = d-f */
        FE_MUL(0, 96, 160)        /* a = d*f */
        FE_MUL121665(160, 64)     /* f = 121665*c */
        FE_ADD(160, 160, 96)      /* f += d */
        FE_MUL(96, 32, 192)       /* d = b*x */
        FE_MUL(64, 64, 160)       /* c *= f */
        FE_COPY(32, 128)          /* b = e */
        "decl 32(%%rsp)\n\t"
        "jns 1b\n\t"
        FE_FINAL_CSWAP()
        FE_FRAME_LEAVE()
        : "+S"(pw), "+D"(pz)
        :
        : FE_CLOBBER);

    fe64_inv(w.c, w.c);
    pw = &w;
    __asm__ volatile(
        FE_FRAME_ENTER()
        FE_SET_BASE_FROM_RSI()
        FE_MUL(0, 0, 64)          /* a *= c */
        FE_FRAME_LEAVE()
        : "+S"(pw)
        :
        : "rdi", FE_CLOBBER);
    fe64_tobytes(q, w.a);
    cl_secure_zero(&w, sizeof(w));
    cl_secure_zero(z, sizeof(z));
}

#elif defined(CRYPTOLIB_FE64_FORCE_C) || \
      (defined(__SIZEOF_INT128__) && __SIZEOF_INT128__ == 16)

/* C fe64：可移植 4x64 域运算（模 2^256-38 部分约简）+ 与 asm 同序的
 * Montgomery 阶梯，对齐 OpenSSL 不变量；tobytes 先折 bit255（2^255≡19）
 * 再条件减 p。已过 RFC7748 向量与 fe64/fe51 随机差分
 * （x25519.fe64_fe51_diff），aarch64 默认走此路径（available=1），
 * x86 仍走上方 BMI2+ADX 汇编。 */

/* 热路径域运算强制内联：让阶梯里的 a/b/c/d/e/f/x 有机会常驻寄存器，
 * 省掉每轮 18 次调用/内存往返（实测 X25519 +10% 量级）。 */
#if defined(__GNUC__)
#define FE64_HOT static __inline__ __attribute__((always_inline))
#else
#define FE64_HOT static inline
#endif

static uint64_t c_fe64_load_le64(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

static void c_fe64_store_le64(uint8_t *p, uint64_t v)
{
    memcpy(p, &v, 8);
}

FE64_HOT void c_fe64_fold38(uint64_t h[4], uint64_t c)
{
    unsigned __int128 u;

    u = (unsigned __int128)h[0] + (unsigned __int128)c * 38ULL;
    h[0] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)h[1] + c;
    h[1] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)h[2] + c;
    h[2] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)h[3] + c;
    h[3] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    /* 若越过 2^256，剩余值 < c*38 < 2^64，补 38 不会再进位 */
    h[0] += (0ULL - c) & 38ULL;
}

FE64_HOT void c_fe64_fold38_sub(uint64_t h[4], uint64_t c)
{
    unsigned __int128 u;
    uint64_t br;

    u = (unsigned __int128)h[0] - (unsigned __int128)c;
    h[0] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    u = (unsigned __int128)h[1] - br;
    h[1] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    u = (unsigned __int128)h[2] - br;
    h[2] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    u = (unsigned __int128)h[3] - br;
    h[3] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    /* 再借则再减 38（与 asm FE_SUB 二次修正同构） */
    u = (unsigned __int128)h[0] - ((0ULL - br) & 38ULL);
    h[0] = (uint64_t)u;
}

/* 宽积约简：避免先落 8 肢数组再读回 */
FE64_HOT void c_fe64_reduce8(uint64_t out[4], uint64_t t0, uint64_t t1,
                             uint64_t t2, uint64_t t3, uint64_t t4,
                             uint64_t t5, uint64_t t6, uint64_t t7)
{
    unsigned __int128 u;
    uint64_t c;

    u = (unsigned __int128)t0 + (unsigned __int128)t4 * 38ULL;
    out[0] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)t1 + (unsigned __int128)t5 * 38ULL + c;
    out[1] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)t2 + (unsigned __int128)t6 * 38ULL + c;
    out[2] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)t3 + (unsigned __int128)t7 * 38ULL + c;
    out[3] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    c_fe64_fold38(out, c);
}

#if defined(__aarch64__) && defined(CRYPTOLIB_FE64_ARM_ASM)
/* opt-in：x25519_fe64_arm64.S；M4 上尚未稳定超过内联 C，默认关 */
void cl_fe64_mul_arm(uint64_t r[4], const uint64_t a[4], const uint64_t b[4]);
void cl_fe64_sqr_arm(uint64_t r[4], const uint64_t a[4]);

FE64_HOT void c_fe64_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    cl_fe64_mul_arm(r, a, b);
}

FE64_HOT void c_fe64_sqr(uint64_t r[4], const uint64_t a[4])
{
    cl_fe64_sqr_arm(r, a);
}
#else
/*
 * 4×64 乘法/平方：展开 schoolbook，每次只累加一个 128 位积（保证不撑爆
 * __int128）。平方先算上三角再按肢加倍交叉项，对齐 x86 FE_SQR。
 */
FE64_HOT void c_fe64_mul(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3];
    unsigned __int128 p;
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;

    /* row a0 */
    p = (unsigned __int128)a0 * b0;
    t0 = (uint64_t)p;
    t1 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a0 * b1 + t1;
    t1 = (uint64_t)p;
    t2 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a0 * b2 + t2;
    t2 = (uint64_t)p;
    t3 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a0 * b3 + t3;
    t3 = (uint64_t)p;
    t4 = (uint64_t)(p >> 64);

    /* row a1 */
    p = (unsigned __int128)a1 * b0 + t1;
    t1 = (uint64_t)p;
    t5 = (uint64_t)(p >> 64); /* tmp carry into t2 */
    p = (unsigned __int128)a1 * b1 + t2 + t5;
    t2 = (uint64_t)p;
    t5 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a1 * b2 + t3 + t5;
    t3 = (uint64_t)p;
    t5 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a1 * b3 + t4 + t5;
    t4 = (uint64_t)p;
    t5 = (uint64_t)(p >> 64);

    /* row a2 */
    p = (unsigned __int128)a2 * b0 + t2;
    t2 = (uint64_t)p;
    t6 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a2 * b1 + t3 + t6;
    t3 = (uint64_t)p;
    t6 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a2 * b2 + t4 + t6;
    t4 = (uint64_t)p;
    t6 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a2 * b3 + t5 + t6;
    t5 = (uint64_t)p;
    t6 = (uint64_t)(p >> 64);

    /* row a3 */
    p = (unsigned __int128)a3 * b0 + t3;
    t3 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a3 * b1 + t4 + t7;
    t4 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a3 * b2 + t5 + t7;
    t5 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a3 * b3 + t6 + t7;
    t6 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);

    c_fe64_reduce8(r, t0, t1, t2, t3, t4, t5, t6, t7);
}

FE64_HOT void c_fe64_sqr(uint64_t r[4], const uint64_t a[4])
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
    unsigned __int128 p;
    uint64_t x1, x2, x3, x4, x5, x6;
    uint64_t t0, t1, t2, t3, t4, t5, t6, t7;
    uint64_t c, d1, d2, d3;

    /* 交叉项各累加一次，再整链加倍，最后加对角 */
    p = (unsigned __int128)a0 * a1;
    x1 = (uint64_t)p;
    x2 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a0 * a2 + x2;
    x2 = (uint64_t)p;
    x3 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a0 * a3 + x3;
    x3 = (uint64_t)p;
    x4 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a1 * a2 + x3;
    x3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)a1 * a3 + x4 + c;
    x4 = (uint64_t)p;
    x5 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a2 * a3 + x5;
    x5 = (uint64_t)p;
    x6 = (uint64_t)(p >> 64);

    p = (unsigned __int128)x1 << 1;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = ((unsigned __int128)x2 << 1) + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = ((unsigned __int128)x3 << 1) + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = ((unsigned __int128)x4 << 1) + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = ((unsigned __int128)x5 << 1) + c;
    t5 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = ((unsigned __int128)x6 << 1) + c;
    t6 = (uint64_t)p;
    t7 = (uint64_t)(p >> 64);

    p = (unsigned __int128)a0 * a0;
    t0 = (uint64_t)p;
    d1 = (uint64_t)(p >> 64);
    p = (unsigned __int128)a1 * a1;
    d2 = (uint64_t)p;
    d3 = (uint64_t)(p >> 64);

    p = (unsigned __int128)t1 + d1;
    t1 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t2 + d2 + c;
    t2 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t3 + d3 + c;
    t3 = (uint64_t)p;
    c = (uint64_t)(p >> 64);

    p = (unsigned __int128)a2 * a2 + t4 + c;
    t4 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    p = (unsigned __int128)t5 + c;
    t5 = (uint64_t)p;
    c = (uint64_t)(p >> 64);

    p = (unsigned __int128)a3 * a3 + t6 + c;
    t6 = (uint64_t)p;
    c = (uint64_t)(p >> 64);
    t7 += c;

    c_fe64_reduce8(r, t0, t1, t2, t3, t4, t5, t6, t7);
}
#endif /* aarch64 && CRYPTOLIB_FE64_ARM_ASM */

FE64_HOT void c_fe64_add(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    unsigned __int128 u;
    uint64_t c;

    u = (unsigned __int128)a[0] + b[0];
    r[0] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)a[1] + b[1] + c;
    r[1] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)a[2] + b[2] + c;
    r[2] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)a[3] + b[3] + c;
    r[3] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    c_fe64_fold38(r, c);
}

FE64_HOT void c_fe64_sub(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    unsigned __int128 u;
    uint64_t br;

    u = (unsigned __int128)a[0] - b[0];
    r[0] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    u = (unsigned __int128)a[1] - b[1] - br;
    r[1] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    u = (unsigned __int128)a[2] - b[2] - br;
    r[2] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    u = (unsigned __int128)a[3] - b[3] - br;
    r[3] = (uint64_t)u;
    br = (uint64_t)(u >> 64) & 1u;
    /* 无分支：借位取决于秘密标量，不能用 if */
    c_fe64_fold38_sub(r, (0ULL - br) & 38ULL);
}

FE64_HOT void c_fe64_mul121665(uint64_t r[4], const uint64_t a[4])
{
    unsigned __int128 u;
    uint64_t c;

    u = (unsigned __int128)a[0] * 121665ULL;
    r[0] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)a[1] * 121665ULL + c;
    r[1] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)a[2] * 121665ULL + c;
    r[2] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    u = (unsigned __int128)a[3] * 121665ULL + c;
    r[3] = (uint64_t)u;
    c = (uint64_t)(u >> 64);
    c_fe64_fold38(r, c);
}

FE64_HOT void c_fe64_cswap(uint64_t p[4], uint64_t q[4], uint64_t mask)
{
    uint64_t x0 = (p[0] ^ q[0]) & mask;
    uint64_t x1 = (p[1] ^ q[1]) & mask;
    uint64_t x2 = (p[2] ^ q[2]) & mask;
    uint64_t x3 = (p[3] ^ q[3]) & mask;
    p[0] ^= x0;
    q[0] ^= x0;
    p[1] ^= x1;
    q[1] ^= x1;
    p[2] ^= x2;
    q[2] ^= x2;
    p[3] ^= x3;
    q[3] ^= x3;
}

static void c_fe64_frombytes(uint64_t r[4], const uint8_t s[32])
{
    r[0] = c_fe64_load_le64(s);
    r[1] = c_fe64_load_le64(s + 8);
    r[2] = c_fe64_load_le64(s + 16);
    r[3] = c_fe64_load_le64(s + 24) & 0x7fffffffffffffffULL;
}

/* 全约简到 [0,p)：先折 bit255（*19），再条件减 p */
static void c_fe64_tobytes(uint8_t s[32], const uint64_t a[4])
{
    uint64_t n[4], t[4];
    unsigned __int128 u;
    uint64_t c, top;
    int i;

    n[0] = a[0];
    n[1] = a[1];
    n[2] = a[2];
    n[3] = a[3];
    top = n[3] >> 63;
    n[3] &= 0x7fffffffffffffffULL;
    c = 19ULL * top;
    for (i = 0; i < 4; i++) {
        u = (unsigned __int128)n[i] + c;
        n[i] = (uint64_t)u;
        c = (uint64_t)(u >> 64);
    }

    /* t = n + 19；若 t 的 bit255 置位则 n >= p，取 t 清顶位 */
    c = 19;
    for (i = 0; i < 4; i++) {
        u = (unsigned __int128)n[i] + c;
        t[i] = (uint64_t)u;
        c = (uint64_t)(u >> 64);
    }
    c = 0ULL - (t[3] >> 63);
    t[3] &= 0x7fffffffffffffffULL;
    for (i = 0; i < 4; i++)
        n[i] ^= (n[i] ^ t[i]) & c;

    c_fe64_store_le64(s, n[0]);
    c_fe64_store_le64(s + 8, n[1]);
    c_fe64_store_le64(s + 16, n[2]);
    c_fe64_store_le64(s + 24, n[3]);
}

static void c_fe64_sqn(uint64_t r[4], const uint64_t a[4], int n)
{
    int i;
    c_fe64_sqr(r, a);
    for (i = 1; i < n; i++)
        c_fe64_sqr(r, r);
}

/* z^(2^255-21)，链与 asm/donna crecip 一致 */
static void c_fe64_inv(uint64_t o[4], const uint64_t z[4])
{
    uint64_t a[4], b[4], c[4], t[4];

    c_fe64_sqr(a, z);           /* 2 */
    c_fe64_sqn(t, a, 2);        /* 8 */
    c_fe64_mul(b, t, z);        /* 9 */
    c_fe64_mul(a, b, a);        /* 11 */
    c_fe64_sqr(t, a);           /* 22 */
    c_fe64_mul(b, t, b);        /* 31 = 2^5-1 */
    c_fe64_sqn(t, b, 5);
    c_fe64_mul(b, t, b);        /* 2^10-1 */
    c_fe64_sqn(t, b, 10);
    c_fe64_mul(c, t, b);        /* 2^20-1 */
    c_fe64_sqn(t, c, 20);
    c_fe64_mul(t, t, c);        /* 2^40-1 */
    c_fe64_sqn(t, t, 10);
    c_fe64_mul(b, t, b);        /* 2^50-1 */
    c_fe64_sqn(t, b, 50);
    c_fe64_mul(c, t, b);        /* 2^100-1 */
    c_fe64_sqn(t, c, 100);
    c_fe64_mul(t, t, c);        /* 2^200-1 */
    c_fe64_sqn(t, t, 50);
    c_fe64_mul(t, t, b);        /* 2^250-1 */
    c_fe64_sqn(t, t, 5);
    c_fe64_mul(o, t, a);        /* 2^255-21 */
}

/* 纯 C 可移植实现，无 ISA 要求；soft-forced 下同样可用。 */
int x25519_fe64_available(void)
{
    return 1;
}

void x25519_scalarmult_fe64(uint8_t q[32], const uint8_t n[32],
                            const uint8_t p[32])
{
    uint64_t a[4], b[4], c[4], d[4], e[4], f[4], x[4];
    uint8_t z[32];
    int i, swap;

    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    memset(c, 0, sizeof(c));
    memset(d, 0, sizeof(d));
    memset(e, 0, sizeof(e));
    memset(f, 0, sizeof(f));
    memcpy(z, n, 32);
    z[0] &= 248;
    z[31] &= 127;
    z[31] |= 64;
    /* 基点 u=9：跳过 frombytes（keygen 热路径） */
    {
        int is_base = (p[0] == 9);
        int k;

        for (k = 1; k < 32; k++)
            is_base &= (p[k] == 0);
        if (is_base) {
            memset(x, 0, sizeof(x));
            x[0] = 9;
        } else {
            c_fe64_frombytes(x, p);
        }
    }
    memcpy(b, x, 32);
    a[0] = 1;
    d[0] = 1;
    swap = 0;
    for (i = 254; i >= 0; i--) {
        int bit = (z[i >> 3] >> (i & 7)) & 1;
        uint64_t mask = 0 - (uint64_t)(swap ^ bit);
        c_fe64_cswap(a, b, mask);
        c_fe64_cswap(c, d, mask);
        swap = bit;
        /* 与 x86 asm 阶梯同序 */
        c_fe64_add(e, a, c);
        c_fe64_sub(a, a, c);
        c_fe64_add(c, b, d);
        c_fe64_sub(b, b, d);
        c_fe64_sqr(d, e);
        c_fe64_sqr(f, a);
        c_fe64_mul(a, c, a);
        c_fe64_mul(c, b, e);
        c_fe64_add(e, a, c);
        c_fe64_sub(a, a, c);
        c_fe64_sqr(b, a);
        c_fe64_sqr(e, e);
        c_fe64_sub(c, d, f);
        c_fe64_mul(a, d, f);
        c_fe64_mul121665(f, c);
        c_fe64_add(f, f, d);
        c_fe64_mul(d, b, x);
        c_fe64_mul(c, c, f);
        memcpy(b, e, 32);
    }
    {
        uint64_t mask = 0 - (uint64_t)swap;
        c_fe64_cswap(a, b, mask);
        c_fe64_cswap(c, d, mask);
    }
    c_fe64_inv(c, c);
    c_fe64_mul(a, a, c);
    c_fe64_tobytes(q, a);
    cl_secure_zero(z, sizeof(z));
}

#else

int x25519_fe64_available(void)
{
    return 0;
}

void x25519_scalarmult_fe64(uint8_t q[32], const uint8_t n[32],
                            const uint8_t p[32])
{
    (void)q;
    (void)n;
    (void)p;
}

#endif
