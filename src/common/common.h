#ifndef CRYPTOLIB_COMMON_H
#define CRYPTOLIB_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CL_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define CL_UNUSED(x) ((void)(x))

#define CL_MIN(a, b) ((a) < (b) ? (a) : (b))
#define CL_MAX(a, b) ((a) > (b) ? (a) : (b))

#if defined(_MSC_VER)
#define CL_INLINE static __inline
#else
#define CL_INLINE static inline
#endif

CL_INLINE uint32_t cl_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

CL_INLINE uint64_t cl_load_be64(const uint8_t *p)
{
    return ((uint64_t)cl_load_be32(p) << 32) | (uint64_t)cl_load_be32(p + 4);
}

CL_INLINE void cl_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

CL_INLINE void cl_store_be64(uint8_t *p, uint64_t v)
{
    cl_store_be32(p, (uint32_t)(v >> 32));
    cl_store_be32(p + 4, (uint32_t)v);
}

CL_INLINE uint32_t cl_load_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

CL_INLINE void cl_store_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

CL_INLINE uint32_t cl_rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << ((32u - n) & 31u));
}

CL_INLINE uint32_t cl_rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> ((32u - n) & 31u));
}

CL_INLINE uint64_t cl_rotr64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << ((64u - n) & 63u));
}

CL_INLINE uint64_t cl_rotl64(uint64_t x, unsigned n)
{
    return (x << n) | (x >> ((64u - n) & 63u));
}

/* 大端字节长度与位长度换算, 避免 size_t 溢出 */
CL_INLINE int cl_bits_to_bytes(size_t bits, size_t *bytes)
{
    if (bits > ((size_t)-1) - 7)
        return -1;
    *bytes = (bits + 7) / 8;
    return 0;
}

#endif /* CRYPTOLIB_COMMON_H */
