#ifndef CRYPTOLIB_COMMON_ONCE_H
#define CRYPTOLIB_COMMON_ONCE_H

#include <stdatomic.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#define CL_ONCE_YIELD() ((void)SwitchToThread())
#else
#include <sched.h>
#define CL_ONCE_YIELD() ((void)sched_yield())
#endif

/*
 * 一次性初始化。普通 int 标志在弱内存序（ARM）上会让其他线程
 * 先看到标志、后看到表内容；这里用 acquire/release 保证次序。
 *
 *   static ClOnce once;
 *   if (cl_once_begin(&once)) { ...建表...; cl_once_end(&once, ok); }
 *
 * ok=0 时回到未初始化状态，下次调用重试。
 */
typedef atomic_int ClOnce;

enum { CL_ONCE_NEW = 0, CL_ONCE_BUSY = 1, CL_ONCE_DONE = 2 };

static inline int cl_once_begin(ClOnce *once)
{
    for (;;) {
        int st = atomic_load_explicit(once, memory_order_acquire);

        if (st == CL_ONCE_DONE)
            return 0;
        if (st == CL_ONCE_NEW &&
            atomic_compare_exchange_strong_explicit(
                once, &st, CL_ONCE_BUSY, memory_order_acquire,
                memory_order_acquire))
            return 1;
        if (st == CL_ONCE_BUSY)
            CL_ONCE_YIELD();
    }
}

static inline void cl_once_end(ClOnce *once, int ok)
{
    atomic_store_explicit(once, ok ? CL_ONCE_DONE : CL_ONCE_NEW,
                          memory_order_release);
}

#endif
