/*
 * SHA-512 硬件/指令加速占位。
 * 曾尝试 AVX2 仅 bswap、以及 BMI2 RORX；本机 Release 相对标量无稳定收益，默认关闭。
 */
#include "digest/digest_internal.h"

#include <stdint.h>

int cl_sha512_compress_hw(uint64_t h[8], const uint8_t block[128])
{
    (void)h;
    (void)block;
    return 0;
}

size_t cl_sha512_update_hw(uint64_t h[8], const uint8_t *data, size_t len)
{
    (void)h;
    (void)data;
    (void)len;
    return 0;
}
