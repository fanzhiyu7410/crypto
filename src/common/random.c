#include "common/random.h"
#include "cryptolib.h"

#include <limits.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>

int cl_random_bytes(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;

    if (buf == NULL && len != 0)
        return CryptoErrParam;

    while (len > 0) {
        ULONG chunk = (len > (size_t)ULONG_MAX) ? ULONG_MAX : (ULONG)len;
        NTSTATUS st = BCryptGenRandom(NULL, p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st != 0)
            return CryptoErrRandom;
        p += chunk;
        len -= chunk;
    }
    return CryptoOK;
}

#elif defined(__linux__)
#include <errno.h>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>

int cl_random_bytes(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;

    if (buf == NULL && len != 0)
        return CryptoErrParam;

    while (done < len) {
        ssize_t n = getrandom(p + done, len - done, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        done += (size_t)n;
    }
    if (done == len)
        return CryptoOK;

    /* 回退到 /dev/urandom */
    {
        int fd = open("/dev/urandom", O_RDONLY);
        if (fd < 0)
            return CryptoErrRandom;
        while (done < len) {
            ssize_t n = read(fd, p + done, len - done);
            if (n <= 0) {
                if (n < 0 && errno == EINTR)
                    continue;
                close(fd);
                return CryptoErrRandom;
            }
            done += (size_t)n;
        }
        close(fd);
    }
    return CryptoOK;
}

#elif defined(__APPLE__)
#include <errno.h>
#include <sys/random.h> /* getentropy */

int cl_random_bytes(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;

    if (buf == NULL && len != 0)
        return CryptoErrParam;

    /* getentropy 单次最多 256 字节；避免每次 fopen(/dev/urandom) */
    while (len > 0) {
        size_t chunk = len > 256u ? 256u : len;
        if (getentropy(p, chunk) != 0)
            return CryptoErrRandom;
        p += chunk;
        len -= chunk;
    }
    return CryptoOK;
}

#else
#include <stdio.h>

int cl_random_bytes(void *buf, size_t len)
{
    FILE *fp;

    if (buf == NULL && len != 0)
        return CryptoErrParam;

    fp = fopen("/dev/urandom", "rb");
    if (fp == NULL)
        return CryptoErrRandom;
    if (len > 0 && fread(buf, 1, len, fp) != len) {
        fclose(fp);
        return CryptoErrRandom;
    }
    fclose(fp);
    return CryptoOK;
}
#endif
