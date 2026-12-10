/*
 * SM3 compress: SSSE3 big-endian load + SIMD message schedule helpers.
 */
#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/cpu.h"

#include <stdint.h>
#include <string.h>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define CL_SM3_HW 1
#include <tmmintrin.h>
#endif

CL_INLINE uint32_t sm3_hw_p0(uint32_t x)
{
    return x ^ cl_rotl32(x, 9) ^ cl_rotl32(x, 17);
}

CL_INLINE uint32_t sm3_hw_p1(uint32_t x)
{
    return x ^ cl_rotl32(x, 15) ^ cl_rotl32(x, 23);
}

CL_INLINE uint32_t sm3_hw_ff(uint32_t x, uint32_t y, uint32_t z, int j)
{
    return (j < 16) ? (x ^ y ^ z) : ((x & y) | (x & z) | (y & z));
}

CL_INLINE uint32_t sm3_hw_gg(uint32_t x, uint32_t y, uint32_t z, int j)
{
    return (j < 16) ? (x ^ y ^ z) : ((x & y) | (~x & z));
}

#if defined(CL_SM3_HW)
#if defined(__GNUC__) || defined(__clang__)
__attribute__((target("ssse3")))
#endif
static void sm3_compress_ssse3(uint32_t v[8], const uint8_t block[64])
{
    uint32_t w[68];
    uint32_t w1[64];
    uint32_t a, b, c, d, e, f, g, h;
    int j;
    const __m128i mask =
        _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);

    /* 一次加载 16 个 BE 字 */
    for (j = 0; j < 4; j++) {
        __m128i m = _mm_loadu_si128((const __m128i *)(block + j * 16));
        m = _mm_shuffle_epi8(m, mask);
        _mm_storeu_si128((__m128i *)(w + j * 4), m);
    }

    for (j = 16; j < 68; j++) {
        uint32_t x = w[j - 16] ^ w[j - 9] ^ cl_rotl32(w[j - 3], 15);
        w[j] = sm3_hw_p1(x) ^ cl_rotl32(w[j - 13], 7) ^ w[j - 6];
    }

    /* w1[j] = w[j] ^ w[j+4]，按 4 字一批 XOR */
    for (j = 0; j < 64; j += 4) {
        __m128i a4 = _mm_loadu_si128((const __m128i *)(w + j));
        __m128i b4 = _mm_loadu_si128((const __m128i *)(w + j + 4));
        _mm_storeu_si128((__m128i *)(w1 + j), _mm_xor_si128(a4, b4));
    }

    a = v[0];
    b = v[1];
    c = v[2];
    d = v[3];
    e = v[4];
    f = v[5];
    g = v[6];
    h = v[7];

    for (j = 0; j < 64; j++) {
        uint32_t t = (j < 16) ? 0x79cc4519u : 0x7a879d8au;
        uint32_t a12 = cl_rotl32(a, 12);
        uint32_t ss1 = cl_rotl32(a12 + e + cl_rotl32(t, (unsigned)j & 31u), 7);
        uint32_t ss2 = ss1 ^ a12;
        uint32_t tt1 = sm3_hw_ff(a, b, c, j) + d + ss2 + w1[j];
        uint32_t tt2 = sm3_hw_gg(e, f, g, j) + h + ss1 + w[j];

        d = c;
        c = cl_rotl32(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = cl_rotl32(f, 19);
        f = e;
        e = sm3_hw_p0(tt2);
    }

    v[0] ^= a;
    v[1] ^= b;
    v[2] ^= c;
    v[3] ^= d;
    v[4] ^= e;
    v[5] ^= f;
    v[6] ^= g;
    v[7] ^= h;
}
#endif

int cl_sm3_compress_hw(uint32_t v[8], const uint8_t block[64])
{
    /* 保留实现供后续改进；默认不启用（实测慢于或持平标量） */
    (void)v;
    (void)block;
#if defined(CL_SM3_HW)
    (void)sm3_compress_ssse3;
#endif
    return 0;
}
