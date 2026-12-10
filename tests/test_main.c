#include "test_framework.h"
#include "test_util.h"

#include <stdio.h>

int main(void)
{
    tu_init();
    printf("cryptolib 单元测试 (版本 %s)\n\n", crypto_version());
    return test_run_all();
}
