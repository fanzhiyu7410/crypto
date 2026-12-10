#ifndef CRYPTOLIB_COMMON_RANDOM_H
#define CRYPTOLIB_COMMON_RANDOM_H

#include <stddef.h>
#include <stdint.h>

/* 平台随机数实现, 成功返回 0, 失败返回 CryptoErrRandom */
int cl_random_bytes(void *buf, size_t len);

#endif /* CRYPTOLIB_COMMON_RANDOM_H */
