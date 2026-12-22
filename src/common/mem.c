#include "common/mem.h"

#include "common/ct.h"

#include <stdint.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64)
#include <emmintrin.h>
#define CL_XOR_SSE2 1
#elif defined(__aarch64__)
#include <arm_neon.h>
#define CL_XOR_NEON 1
#endif

void cl_secure_zero(void *p, size_t n)
{
#if defined(__GNUC__) || defined(__clang__)
    /* memset + 编译屏障：写入不会被当作死存储删掉，且远快于逐字节 volatile */
    if (p == NULL || n == 0)
        return;
    memset(p, 0, n);
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (v != NULL && n-- > 0) {
        *v++ = 0;
    }
#endif
}

int cl_ct_memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    unsigned char diff = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        diff |= (unsigned char)(pa[i] ^ pb[i]);
    }
    CL_CT_PUBLIC(&diff, sizeof(diff)); /* 是否相等本身是公开结论 */
    return (int)diff;
}

void cl_xor_bytes(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t n)
{
    size_t i = 0;

#if defined(CL_XOR_SSE2)
    for (; i + 16u <= n; i += 16u) {
        __m128i x = _mm_loadu_si128((const __m128i *)(a + i));
        __m128i y = _mm_loadu_si128((const __m128i *)(b + i));
        _mm_storeu_si128((__m128i *)(out + i), _mm_xor_si128(x, y));
    }
#elif defined(CL_XOR_NEON)
    for (; i + 16u <= n; i += 16u) {
        uint8x16_t x = vld1q_u8(a + i);
        uint8x16_t y = vld1q_u8(b + i);
        vst1q_u8(out + i, veorq_u8(x, y));
    }
#else
    for (; i + 8u <= n; i += 8u) {
        uint64_t x, y;
        memcpy(&x, a + i, 8);
        memcpy(&y, b + i, 8);
        x ^= y;
        memcpy(out + i, &x, 8);
    }
#endif
    for (; i < n; i++)
        out[i] = (uint8_t)(a[i] ^ b[i]);
}
