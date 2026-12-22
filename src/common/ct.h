#ifndef CRYPTOLIB_COMMON_CT_H
#define CRYPTOLIB_COMMON_CT_H

#include <stdint.h>

/*
 * 常数时间代码的公共约定。
 *
 * cl_ct_barrier：让编译器看不穿掩码的取值，防止它把掩码选择还原成分支。
 *
 * CL_CT_SECRET / CL_CT_PUBLIC：平时是空操作。用 -DCRYPTOLIB_CTGRIND=ON 构建后，
 * 前者把内存标成“未初始化”，valgrind memcheck 会报告所有依赖它的分支和下标；
 * 后者撤销标记，只用于按协议本来就公开、或以可忽略概率成立的判断。
 */
static inline uint64_t cl_ct_barrier(uint64_t v)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
#endif
    return v;
}

/* bit 只能是 0 或 1；返回全 0 或全 1 */
static inline uint64_t cl_ct_mask(uint64_t bit)
{
    return cl_ct_barrier((uint64_t)0 - bit);
}

#if defined(CRYPTOLIB_CTGRIND)
#include <valgrind/memcheck.h>
#define CL_CT_SECRET(p, n) ((void)VALGRIND_MAKE_MEM_UNDEFINED((p), (n)))
#define CL_CT_PUBLIC(p, n) ((void)VALGRIND_MAKE_MEM_DEFINED((p), (n)))
#else
#define CL_CT_SECRET(p, n) ((void)0)
#define CL_CT_PUBLIC(p, n) ((void)0)
#endif

#endif /* CRYPTOLIB_COMMON_CT_H */
