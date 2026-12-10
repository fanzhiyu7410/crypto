#ifndef TEST_FRAMEWORK_H
#define TEST_FRAMEWORK_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "cryptolib.h"

typedef void (*TestFn)(void);

void test_register(const char *suite, const char *name, TestFn fn);
void test_fail(const char *file, int line, const char *expr);
void test_skip(const char *reason);
int test_run_all(void);

/*
 * TEST(套件, 用例) 定义并自动注册一个测试。
 * 依赖 GCC/Clang 的 constructor 属性；MSVC 下需改为显式注册。
 */
#if defined(__GNUC__) || defined(__clang__)
#define TEST(suite, name)                                                      \
    static void suite##_##name(void);                                          \
    __attribute__((constructor)) static void test_reg_##suite##_##name(void)   \
    {                                                                          \
        test_register(#suite, #name, suite##_##name);                          \
    }                                                                          \
    static void suite##_##name(void)
#else
#error "当前测试框架需要 GCC/Clang 的 constructor 属性"
#endif

#define TEST_SKIP(reason)                                                      \
    do {                                                                       \
        test_skip(reason);                                                     \
        return;                                                                \
    } while (0)

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            test_fail(__FILE__, __LINE__, #cond);                              \
            return;                                                            \
        }                                                                      \
    } while (0)

#define CHECK_MSG(cond, msg)                                                   \
    do {                                                                       \
        if (!(cond)) {                                                         \
            test_fail(__FILE__, __LINE__, (msg));                              \
            return;                                                            \
        }                                                                      \
    } while (0)

#define CHECK_OK(expr)                                                         \
    do {                                                                       \
        int st_ = (expr);                                                      \
        if (st_ != 0) {                                                        \
            char msg_[192];                                                    \
            snprintf(msg_, sizeof(msg_), "%s => %d (%s)", #expr, st_,          \
                     crypto_status_string(st_));                               \
            test_fail(__FILE__, __LINE__, msg_);                               \
            return;                                                            \
        }                                                                      \
    } while (0)

#define CHECK_ERR(expr, expected)                                              \
    do {                                                                       \
        int st_ = (expr);                                                      \
        if (st_ != (expected)) {                                               \
            char msg_[192];                                                    \
            snprintf(msg_, sizeof(msg_), "%s => %d, 期望 %d", #expr, st_,      \
                     (expected));                                              \
            test_fail(__FILE__, __LINE__, msg_);                               \
            return;                                                            \
        }                                                                      \
    } while (0)

#define CHECK_SIZE(actual, expected)                                           \
    do {                                                                       \
        size_t a_ = (size_t)(actual);                                          \
        size_t e_ = (size_t)(expected);                                        \
        if (a_ != e_) {                                                        \
            char msg_[192];                                                    \
            snprintf(msg_, sizeof(msg_), "%s = %lu, 期望 %lu", #actual,        \
                     (unsigned long)a_, (unsigned long)e_);                    \
            test_fail(__FILE__, __LINE__, msg_);                               \
            return;                                                            \
        }                                                                      \
    } while (0)

#define CHECK_BUF(expected, actual, len)                                       \
    do {                                                                       \
        const void *e_ = (expected);                                           \
        const void *a_ = (actual);                                             \
        size_t n_ = (size_t)(len);                                             \
        if (memcmp(e_, a_, n_) != 0) {                                         \
            test_fail(__FILE__, __LINE__, "内存内容不一致: " #expected);       \
            return;                                                            \
        }                                                                      \
    } while (0)

#define CHECK_STR(actual, expected)                                            \
    do {                                                                       \
        const char *a_ = (actual);                                             \
        const char *e_ = (expected);                                           \
        if (a_ == NULL || e_ == NULL || strcmp(a_, e_) != 0) {                 \
            char msg_[256];                                                    \
            snprintf(msg_, sizeof(msg_), "字符串不一致: %s != %s",             \
                     a_ ? a_ : "(null)", e_ ? e_ : "(null)");                  \
            test_fail(__FILE__, __LINE__, msg_);                               \
            return;                                                            \
        }                                                                      \
    } while (0)

#endif /* TEST_FRAMEWORK_H */
