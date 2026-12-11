/*
 * X25519 Montgomery 阶梯，域用 4×64 位。
 * 乘/平方是 MULX+ADX（2^256 ≡ 38）。加减与冻结在阶梯同一段 asm 里，
 * 避免每个域运算都把通用寄存器和整段内存标脏（那会把一轮阶梯撑到约 6KB）。
 * 求逆是 z^(2^255-21)：254 次平方 + 11 次乘法。
 * 不变量：每步之后元素 < 2^256，且与数学值模 (2^255-19) 同余。
 */
#include "curve25519/x25519_fe64.h"

#include "common/cpu.h"
#include "common/mem.h"

#include <string.h>

#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))

/*
 * 域元素基址在 rbp。进入乘/平方前把 rbp/rbx/r13/rcx 压栈，
 * 这样阶梯计数器、标量指针和求逆的平方计数都能活过这一次运算。
 * 临时区（相对进入后的 rsp）：0/8 = b2/b3，16 = 结果指针，32 = 保存的 rbp。
 * 不碰 r12 以外的被调用者保存寄存器的“净效果”由外层保存；这里会改 rbp/rbx，
 * 但离开宏时恢复进入时的值。
 */
#define FE_ENTER()                                                             \
    "pushq %%rcx\n\t"                                                          \
    "pushq %%r13\n\t"                                                          \
    "pushq %%rbx\n\t"                                                          \
    "pushq %%rbp\n\t"                                                          \
    "subq $32, %%rsp\n\t"                                                      \
    "movq 32(%%rsp), %%rax\n\t"

#define FE_LEAVE()                                                             \
    "addq $32, %%rsp\n\t"                                                      \
    "popq %%rbp\n\t"                                                           \
    "popq %%rbx\n\t"                                                           \
    "popq %%r13\n\t"                                                           \
    "popq %%rcx\n\t"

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
    "addq %%rax, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"

#define FE_STORE()                                                             \
    "movq 16(%%rsp), %%rdi\n\t"                                                \
    "movq %%r8, 0(%%rdi)\n\t"                                                  \
    "movq %%r9, 8(%%rdi)\n\t"                                                  \
    "movq %%r10, 16(%%rdi)\n\t"                                                \
    "movq %%r11, 24(%%rdi)\n\t"

/* dst = aa * bb。三者按 rbp 偏移给出，允许 dst 与 aa 或 bb 重叠。 */
#define FE_MUL(dst, aa, bb)                                                    \
    FE_ENTER()                                                                 \
    "leaq " #aa "(%%rax), %%rsi\n\t"                                           \
    "leaq " #dst "(%%rax), %%r8\n\t"                                           \
    "movq %%r8, 16(%%rsp)\n\t"                                                 \
    "movq " #bb "+0(%%rax), %%rbp\n\t"                                         \
    "movq " #bb "+8(%%rax), %%rcx\n\t"                                         \
    "movq " #bb "+16(%%rax), %%r8\n\t"                                         \
    "movq %%r8, 0(%%rsp)\n\t"                                                  \
    "movq " #bb "+24(%%rax), %%r8\n\t"                                         \
    "movq %%r8, 8(%%rsp)\n\t"                                                  \
    "movq 0(%%rsi), %%rdx\n\t"                                                 \
    "mulxq %%rbp, %%r8, %%rax\n\t"                                             \
    "xorl %%edi, %%edi\n\t"                                                    \
    "mulxq %%rcx, %%r9, %%rbx\n\t"                                             \
    "adcxq %%rax, %%r9\n\t"                                                    \
    "mulxq 0(%%rsp), %%r10, %%rax\n\t"                                         \
    "adcxq %%rbx, %%r10\n\t"                                                   \
    "mulxq 8(%%rsp), %%r11, %%r12\n\t"                                         \
    "adcxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rdi, %%r12\n\t"                                                   \
    "movq 8(%%rsi), %%rdx\n\t"                                                 \
    "mulxq %%rbp, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r9\n\t"                                                    \
    "adcxq %%rbx, %%r10\n\t"                                                   \
    "mulxq %%rcx, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r10\n\t"                                                   \
    "adcxq %%rbx, %%r11\n\t"                                                   \
    "mulxq 0(%%rsp), %%rax, %%rbx\n\t"                                         \
    "adoxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rbx, %%r12\n\t"                                                   \
    "mulxq 8(%%rsp), %%rax, %%r13\n\t"                                         \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%rdi, %%r13\n\t"                                                   \
    "adoxq %%rdi, %%r13\n\t"                                                   \
    "movq 16(%%rsi), %%rdx\n\t"                                                \
    "mulxq %%rbp, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r10\n\t"                                                   \
    "adoxq %%rbx, %%r11\n\t"                                                   \
    "mulxq %%rcx, %%rax, %%rbx\n\t"                                            \
    "adcxq %%rax, %%r11\n\t"                                                   \
    "adoxq %%rbx, %%r12\n\t"                                                   \
    "mulxq 0(%%rsp), %%rax, %%rbx\n\t"                                         \
    "adcxq %%rax, %%r12\n\t"                                                   \
    "adoxq %%rbx, %%r13\n\t"                                                   \
    "mulxq 8(%%rsp), %%rax, %%r14\n\t"                                         \
    "adcxq %%rax, %%r13\n\t"                                                   \
    "adoxq %%rdi, %%r14\n\t"                                                   \
    "adcxq %%rdi, %%r14\n\t"                                                   \
    "movq 24(%%rsi), %%rdx\n\t"                                                \
    "mulxq %%rbp, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rbx, %%r12\n\t"                                                   \
    "mulxq %%rcx, %%rax, %%rbx\n\t"                                            \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%rbx, %%r13\n\t"                                                   \
    "mulxq 0(%%rsp), %%rax, %%rbx\n\t"                                         \
    "adoxq %%rax, %%r13\n\t"                                                   \
    "adcxq %%rbx, %%r14\n\t"                                                   \
    "mulxq 8(%%rsp), %%rax, %%r15\n\t"                                         \
    "adoxq %%rax, %%r14\n\t"                                                   \
    "adcxq %%rdi, %%r15\n\t"                                                   \
    "adoxq %%rdi, %%r15\n\t" FE_REDUCE() FE_STORE() FE_LEAVE()

#define FE_SQR(dst, src)                                                       \
    FE_ENTER()                                                                 \
    "leaq " #src "(%%rax), %%rsi\n\t"                                          \
    "leaq " #dst "(%%rax), %%r8\n\t"                                           \
    "movq %%r8, 16(%%rsp)\n\t"                                                 \
    "movq 0(%%rsi), %%rdx\n\t"                                                 \
    "mulxq 0(%%rsi), %%r8, %%r15\n\t"                                          \
    "mulxq 8(%%rsi), %%r9, %%rax\n\t"                                          \
    "xorl %%edi, %%edi\n\t"                                                    \
    "mulxq 16(%%rsi), %%r10, %%rbx\n\t"                                        \
    "adcxq %%rax, %%r10\n\t"                                                   \
    "mulxq 24(%%rsi), %%r11, %%r12\n\t"                                        \
    "adcxq %%rbx, %%r11\n\t"                                                   \
    "adcxq %%rdi, %%r12\n\t"                                                   \
    "movq 8(%%rsi), %%rdx\n\t"                                                 \
    "mulxq 16(%%rsi), %%rax, %%rbx\n\t"                                        \
    "adoxq %%rax, %%r11\n\t"                                                   \
    "adcxq %%rbx, %%r12\n\t"                                                   \
    "mulxq 24(%%rsi), %%rax, %%r13\n\t"                                        \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%rdi, %%r13\n\t"                                                   \
    "adoxq %%rdi, %%r13\n\t"                                                   \
    "movq 16(%%rsi), %%rdx\n\t"                                                \
    "mulxq 24(%%rsi), %%rax, %%r14\n\t"                                        \
    "adoxq %%rax, %%r13\n\t"                                                   \
    "adcxq %%rdi, %%r14\n\t"                                                   \
    "adoxq %%rdi, %%r14\n\t"                                                   \
    "adcxq %%r9, %%r9\n\t"                                                     \
    "adoxq %%r15, %%r9\n\t"                                                    \
    "adcxq %%r10, %%r10\n\t"                                                   \
    "movq 8(%%rsi), %%rdx\n\t"                                                 \
    "mulxq 8(%%rsi), %%rax, %%r15\n\t"                                         \
    "adoxq %%rax, %%r10\n\t"                                                   \
    "adcxq %%r11, %%r11\n\t"                                                   \
    "adoxq %%r15, %%r11\n\t"                                                   \
    "adcxq %%r12, %%r12\n\t"                                                   \
    "movq 16(%%rsi), %%rdx\n\t"                                                \
    "mulxq 16(%%rsi), %%rax, %%r15\n\t"                                        \
    "adoxq %%rax, %%r12\n\t"                                                   \
    "adcxq %%r13, %%r13\n\t"                                                   \
    "adoxq %%r15, %%r13\n\t"                                                   \
    "adcxq %%r14, %%r14\n\t"                                                   \
    "movq 24(%%rsi), %%rdx\n\t"                                                \
    "mulxq 24(%%rsi), %%rax, %%r15\n\t"                                        \
    "adoxq %%rax, %%r14\n\t"                                                   \
    "adcxq %%rdi, %%rdi\n\t"                                                   \
    "adoxq %%r15, %%rdi\n\t"                                                   \
    "movq %%rdi, %%r15\n\t"                                                    \
    "xorl %%edi, %%edi\n\t" FE_REDUCE() FE_STORE() FE_LEAVE()

#define FE_ADD(dst, p, q)                                                      \
    "movq " #p "+0(%%rbp), %%r8\n\t"                                           \
    "addq " #q "+0(%%rbp), %%r8\n\t"                                           \
    "movq " #p "+8(%%rbp), %%r9\n\t"                                           \
    "adcq " #q "+8(%%rbp), %%r9\n\t"                                           \
    "movq " #p "+16(%%rbp), %%r10\n\t"                                         \
    "adcq " #q "+16(%%rbp), %%r10\n\t"                                         \
    "movq " #p "+24(%%rbp), %%r11\n\t"                                         \
    "adcq " #q "+24(%%rbp), %%r11\n\t"                                         \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "andq $38, %%rax\n\t"                                                      \
    "addq %%rax, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"                                                       \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "andq $38, %%rax\n\t"                                                      \
    "addq %%rax, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"                                                       \
    "movq %%r8, " #dst "+0(%%rbp)\n\t"                                         \
    "movq %%r9, " #dst "+8(%%rbp)\n\t"                                         \
    "movq %%r10, " #dst "+16(%%rbp)\n\t"                                       \
    "movq %%r11, " #dst "+24(%%rbp)\n\t"

/* r = p - q + 4p，4p = 2^257 - 76，再按 2^256 ≡ 38 折回。 */
#define FE_SUB(dst, p, q)                                                      \
    "movq " #p "+0(%%rbp), %%r8\n\t"                                           \
    "subq $76, %%r8\n\t"                                                       \
    "movq " #p "+8(%%rbp), %%r9\n\t"                                           \
    "sbbq $0, %%r9\n\t"                                                        \
    "movq " #p "+16(%%rbp), %%r10\n\t"                                         \
    "sbbq $0, %%r10\n\t"                                                       \
    "movq " #p "+24(%%rbp), %%r11\n\t"                                         \
    "sbbq $0, %%r11\n\t"                                                       \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "addq $2, %%rax\n\t"                                                       \
    "subq " #q "+0(%%rbp), %%r8\n\t"                                           \
    "sbbq " #q "+8(%%rbp), %%r9\n\t"                                           \
    "sbbq " #q "+16(%%rbp), %%r10\n\t"                                         \
    "sbbq " #q "+24(%%rbp), %%r11\n\t"                                         \
    "sbbq %%rcx, %%rcx\n\t"                                                    \
    "addq %%rcx, %%rax\n\t"                                                    \
    "imulq $38, %%rax, %%rax\n\t"                                              \
    "addq %%rax, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"                                                       \
    "sbbq %%rax, %%rax\n\t"                                                    \
    "andq $38, %%rax\n\t"                                                      \
    "addq %%rax, %%r8\n\t"                                                     \
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"                                                       \
    "movq %%r8, " #dst "+0(%%rbp)\n\t"                                         \
    "movq %%r9, " #dst "+8(%%rbp)\n\t"                                         \
    "movq %%r10, " #dst "+16(%%rbp)\n\t"                                       \
    "movq %%r11, " #dst "+24(%%rbp)\n\t"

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
    "adcq $0, %%r9\n\t"                                                        \
    "adcq $0, %%r10\n\t"                                                       \
    "adcq $0, %%r11\n\t"                                                       \
    "movq %%r8, " #dst "+0(%%rbp)\n\t"                                         \
    "movq %%r9, " #dst "+8(%%rbp)\n\t"                                         \
    "movq %%r10, " #dst "+16(%%rbp)\n\t"                                       \
    "movq %%r11, " #dst "+24(%%rbp)\n\t"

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

/* 从标量字节取出 r13 指向的那一位，掩码放进 rdx。 */
#define FE_MASK()                                                              \
    "movl %%r13d, %%ecx\n\t"                                                   \
    "shrl $3, %%ecx\n\t"                                                       \
    "movzbl (%%rbx,%%rcx), %%eax\n\t"                                          \
    "movl %%r13d, %%ecx\n\t"                                                   \
    "andl $7, %%ecx\n\t"                                                       \
    "shrl %%cl, %%eax\n\t"                                                     \
    "andl $1, %%eax\n\t"                                                       \
    "negq %%rax\n\t"                                                           \
    "movq %%rax, %%rdx\n\t"

#define FE_CLOBBER                                                             \
    "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", \
        "r14", "r15", "cc", "memory"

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

static uint64_t sub_limb(uint64_t *d, uint64_t a, uint64_t b, uint64_t br)
{
    unsigned __int128 t = (unsigned __int128)a - b - br;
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

    memcpy(w.z, in, 32);
    __asm__ volatile(
        "movq %0, %%rsi\n\t"
        "pushq %%rbx\n\t"
        "pushq %%rbp\n\t"
        "movq %%rsi, %%rbp\n\t"
        /* 偏移：z=0 a=32 b=64 c=96 t=128 r=160。指数链见 donna crecip。 */
        FE_SQR(32, 0)             /* a = z^2 */
        FE_SQR(128, 32)           /* t = z^4 */
        FE_SQR(128, 128)          /* t = z^8 */
        FE_MUL(64, 128, 0)        /* b = z^9 */
        FE_MUL(32, 64, 32)        /* a = z^11 */
        FE_SQR(128, 32)           /* t = z^22 */
        FE_MUL(64, 128, 64)       /* b = z^31 */
        FE_SQR(128, 64)           /* 5 次平方，得到 2^10-1 的底 */
        "movl $4, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(64, 128, 64)       /* b = 2^10-1 */
        FE_SQR(128, 64)
        "movl $9, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(96, 128, 64)       /* c = 2^20-1 */
        FE_SQR(128, 96)
        "movl $19, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(128, 128, 96)      /* t = 2^40-1 */
        "movl $10, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(64, 128, 64)       /* b = 2^50-1 */
        FE_SQR(128, 64)
        "movl $49, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(96, 128, 64)       /* c = 2^100-1 */
        FE_SQR(128, 96)
        "movl $99, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(128, 128, 96)      /* t = 2^200-1 */
        "movl $50, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(128, 128, 64)      /* t = 2^250-1 */
        "movl $5, %%ecx\n\t"
        "1:\n\t" FE_SQR(128, 128) "decl %%ecx\n\t"
        "jnz 1b\n\t"
        FE_MUL(160, 128, 32)      /* r = z^(2^255-21) */
        "popq %%rbp\n\t"
        "popq %%rbx\n\t"
        :
        : "r"(&w)
        : FE_CLOBBER);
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
        "movq %0, %%rsi\n\t"
        "movq %1, %%rdi\n\t"
        "pushq %%rbx\n\t"
        "pushq %%rbp\n\t"
        "movq %%rsi, %%rbp\n\t"
        "movq %%rdi, %%rbx\n\t"
        "movl $254, %%r13d\n\t"
        ".p2align 4\n\t"
        /* 偏移：a=0 b=32 c=64 d=96 e=128 f=160 x=192 */
        "1:\n\t"
        FE_MASK()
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
        FE_SQR(32, 0)             /* b = a^2 */
        FE_SUB(64, 96, 160)       /* c = d-f */
        FE_MUL121665(0, 64)
        FE_ADD(0, 0, 96)          /* a += d */
        FE_MUL(64, 64, 0)         /* c *= a */
        FE_MUL(0, 96, 160)        /* a = d*f */
        FE_MUL(96, 32, 192)       /* d = b*x */
        FE_SQR(32, 128)           /* b = e^2 */
        FE_MASK()
        FE_CSWAP(0, 32)
        FE_CSWAP(64, 96)
        "decl %%r13d\n\t"
        "jns 1b\n\t"
        "popq %%rbp\n\t"
        "popq %%rbx\n\t"
        :
        : "r"(&w), "r"(z)
        : FE_CLOBBER);

    fe64_inv(w.c, w.c);
    __asm__ volatile(
        "movq %0, %%rsi\n\t"
        "pushq %%rbx\n\t"
        "pushq %%rbp\n\t"
        "movq %%rsi, %%rbp\n\t"
        FE_MUL(0, 0, 64)          /* a *= c */
        "popq %%rbp\n\t"
        "popq %%rbx\n\t"
        :
        : "r"(&w)
        : FE_CLOBBER);
    fe64_tobytes(q, w.a);
    cl_secure_zero(&w, sizeof(w));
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
