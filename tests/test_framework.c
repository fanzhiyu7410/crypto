#include "test_framework.h"

#include <stdlib.h>

#define MAX_TESTS 1024

typedef struct {
    const char *suite;
    const char *name;
    TestFn fn;
} TestCase;

static TestCase g_tests[MAX_TESTS];
static size_t g_test_count;
static int g_failures;
static int g_skipped;

void test_register(const char *suite, const char *name, TestFn fn)
{
    if (g_test_count >= MAX_TESTS) {
        fprintf(stderr, "测试数量超过上限 %d\n", MAX_TESTS);
        exit(2);
    }
    g_tests[g_test_count].suite = suite;
    g_tests[g_test_count].name = name;
    g_tests[g_test_count].fn = fn;
    g_test_count++;
}

void test_fail(const char *file, int line, const char *expr)
{
    const char *base = strrchr(file, '/');
    if (base == NULL)
        base = strrchr(file, '\\');
    base = base ? base + 1 : file;
    printf("      %s:%d: %s\n", base, line, expr);
    g_failures++;
}

void test_skip(const char *reason)
{
    printf("      SKIP: %s\n", reason);
    g_skipped++;
}

int test_run_all(void)
{
    size_t i;
    int failed_tests = 0;
    int passed_tests = 0;

    for (i = 0; i < g_test_count; i++) {
        int before = g_failures;
        int skipped_before = g_skipped;

        printf("[ RUN ] %s.%s\n", g_tests[i].suite, g_tests[i].name);
        g_tests[i].fn();

        if (g_failures != before) {
            printf("[FAIL ] %s.%s\n", g_tests[i].suite, g_tests[i].name);
            failed_tests++;
        } else if (g_skipped != skipped_before) {
            printf("[SKIP ] %s.%s\n", g_tests[i].suite, g_tests[i].name);
            passed_tests++;
        } else {
            printf("[  OK ] %s.%s\n", g_tests[i].suite, g_tests[i].name);
            passed_tests++;
        }
    }

    printf("\n========================================\n");
    printf("用例: %d 通过, %d 失败, 断言失败: %d, 跳过: %d\n",
           passed_tests, failed_tests, g_failures, g_skipped);
    printf("========================================\n");
    return failed_tests == 0 ? 0 : 1;
}
