/*
 * SHA-512 x86-64：多块并行消息扩展 + 标量（BMI2）或 xmm（AVX-512VL）轮函数。
 *
 * 扩展部分把 2 个连续分组放进 ymm 的两个 128 位通道同时推进，每个分组分摊到的
 * 向量指令减半（zmm 4 组并行实测更慢：512 位在途时 p1 向量口停用）；轮函数按 16 轮循环，代码留在 uop 缓存内
 * （80 轮全展开会溢出，反而更慢）。
 */
#include "digest/digest_internal.h"

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))

#include "common/mem.h"

#include <immintrin.h>
#include <stdint.h>

static const uint64_t K512X[80] __attribute__((aligned(64))) = {
    0x428A2F98D728AE22ULL, 0x7137449123EF65CDULL, 0xB5C0FBCFEC4D3B2FULL,
    0xE9B5DBA58189DBBCULL, 0x3956C25BF348B538ULL, 0x59F111F1B605D019ULL,
    0x923F82A4AF194F9BULL, 0xAB1C5ED5DA6D8118ULL, 0xD807AA98A3030242ULL,
    0x12835B0145706FBEULL, 0x243185BE4EE4B28CULL, 0x550C7DC3D5FFB4E2ULL,
    0x72BE5D74F27B896FULL, 0x80DEB1FE3B1696B1ULL, 0x9BDC06A725C71235ULL,
    0xC19BF174CF692694ULL, 0xE49B69C19EF14AD2ULL, 0xEFBE4786384F25E3ULL,
    0x0FC19DC68B8CD5B5ULL, 0x240CA1CC77AC9C65ULL, 0x2DE92C6F592B0275ULL,
    0x4A7484AA6EA6E483ULL, 0x5CB0A9DCBD41FBD4ULL, 0x76F988DA831153B5ULL,
    0x983E5152EE66DFABULL, 0xA831C66D2DB43210ULL, 0xB00327C898FB213FULL,
    0xBF597FC7BEEF0EE4ULL, 0xC6E00BF33DA88FC2ULL, 0xD5A79147930AA725ULL,
    0x06CA6351E003826FULL, 0x142929670A0E6E70ULL, 0x27B70A8546D22FFCULL,
    0x2E1B21385C26C926ULL, 0x4D2C6DFC5AC42AEDULL, 0x53380D139D95B3DFULL,
    0x650A73548BAF63DEULL, 0x766A0ABB3C77B2A8ULL, 0x81C2C92E47EDAEE6ULL,
    0x92722C851482353BULL, 0xA2BFE8A14CF10364ULL, 0xA81A664BBC423001ULL,
    0xC24B8B70D0F89791ULL, 0xC76C51A30654BE30ULL, 0xD192E819D6EF5218ULL,
    0xD69906245565A910ULL, 0xF40E35855771202AULL, 0x106AA07032BBD1B8ULL,
    0x19A4C116B8D2D0C8ULL, 0x1E376C085141AB53ULL, 0x2748774CDF8EEB99ULL,
    0x34B0BCB5E19B48A8ULL, 0x391C0CB3C5C95A63ULL, 0x4ED8AA4AE3418ACBULL,
    0x5B9CCA4F7763E373ULL, 0x682E6FF3D6B2B8A3ULL, 0x748F82EE5DEFB2FCULL,
    0x78A5636F43172F60ULL, 0x84C87814A1F0AB72ULL, 0x8CC702081A6439ECULL,
    0x90BEFFFA23631E28ULL, 0xA4506CEBDE82BDE9ULL, 0xBEF9A3F7B2C67915ULL,
    0xC67178F2E372532BULL, 0xCA273ECEEA26619CULL, 0xD186B8C721C0C207ULL,
    0xEADA7DD6CDE0EB1EULL, 0xF57D4F7FEE6ED178ULL, 0x06F067AA72176FBAULL,
    0x0A637DC5A2C898A6ULL, 0x113F9804BEF90DAEULL, 0x1B710B35131C471BULL,
    0x28DB77F523047D84ULL, 0x32CAAB7B40C72493ULL, 0x3C9EBE0A15C9BEBCULL,
    0x431D67C49C100D4CULL, 0x4CC5D4BECB3E42B6ULL, 0x597F299CFC657E2AULL,
    0x5FCB6FAB3AD6FAECULL, 0x6C44198C4A475817ULL,
};

/* 一轮。BC 进入时为 b^c，T2 离开时为 a^b，即下一轮的 b^c。 */
#define RND(a, b, c, d, e, f, g, h, BC, T2, OFF)                               \
    "addq " OFF "(%[wk]), %[" #h "]\n\t"                                       \
    "rorxq $41, %[" #e "], %[t]\n\t"                                           \
    "rorxq $18, %[" #e "], %[" #T2 "]\n\t"                                     \
    "xorq %[" #T2 "], %[t]\n\t"                                                \
    "rorxq $14, %[" #e "], %[" #T2 "]\n\t"                                     \
    "xorq %[" #T2 "], %[t]\n\t"                                                \
    "andnq %[" #g "], %[" #e "], %[" #T2 "]\n\t"                               \
    "addq %[" #T2 "], %[" #h "]\n\t"                                           \
    "movq %[" #e "], %[" #T2 "]\n\t"                                           \
    "andq %[" #f "], %[" #T2 "]\n\t"                                           \
    "addq %[" #T2 "], %[" #h "]\n\t"                                           \
    "addq %[t], %[" #h "]\n\t"                                                 \
    "movq %[" #a "], %[" #T2 "]\n\t"                                           \
    "xorq %[" #b "], %[" #T2 "]\n\t"                                           \
    "addq %[" #h "], %[" #d "]\n\t"                                            \
    "andq %[" #T2 "], %[" #BC "]\n\t"                                          \
    "xorq %[" #b "], %[" #BC "]\n\t"                                           \
    "addq %[" #BC "], %[" #h "]\n\t"                                           \
    "rorxq $39, %[" #a "], %[t]\n\t"                                           \
    "rorxq $34, %[" #a "], %[" #BC "]\n\t"                                     \
    "xorq %[" #BC "], %[t]\n\t"                                                \
    "rorxq $28, %[" #a "], %[" #BC "]\n\t"                                     \
    "xorq %[" #BC "], %[t]\n\t"                                                \
    "addq %[t], %[" #h "]\n\t"

#define RND8(N0, N1, N2, N3)                                                   \
    RND(a, b, c, d, e, f, g, h, x, y, #N0 "*%c[s]")                            \
    RND(h, a, b, c, d, e, f, g, y, x, #N0 "*%c[s]+8")                          \
    RND(g, h, a, b, c, d, e, f, x, y, #N1 "*%c[s]")                            \
    RND(f, g, h, a, b, c, d, e, y, x, #N1 "*%c[s]+8")                          \
    RND(e, f, g, h, a, b, c, d, x, y, #N2 "*%c[s]")                            \
    RND(d, e, f, g, h, a, b, c, y, x, #N2 "*%c[s]+8")                          \
    RND(c, d, e, f, g, h, a, b, x, y, #N3 "*%c[s]")                            \
    RND(b, c, d, e, f, g, h, a, y, x, #N3 "*%c[s]+8")

/* W+K 表中同一分组相邻两对字相距 STRIDE 字节。 */
#define S_ROUNDS16(WKP, STRIDE)                                                  \
    __asm__ __volatile__(                                                      \
        RND8(0, 1, 2, 3) RND8(4, 5, 6, 7)                                      \
        : [a] "+r"(a), [b] "+r"(b), [c] "+r"(c), [d] "+r"(d), [e] "+r"(e),     \
          [f] "+r"(f), [g] "+r"(g), [h] "+r"(h), [x] "+r"(x), [y] "=&r"(y),    \
          [t] "=&r"(t)                                                         \
        : [wk] "r"(WKP), [s] "i"(STRIDE)                                       \
        : "cc", "memory")

#define S_DECL uint64_t a, b, c, d, e, f, g, h, x, y, t
#define S_LOAD()                                                            \
    do {                                                                       \
        a = st[0]; b = st[1]; c = st[2]; d = st[3];                            \
        e = st[4]; f = st[5]; g = st[6]; h = st[7];                            \
        x = b ^ c;                                                             \
    } while (0)

#define S_ADD()                                                                \
    do {                                                                       \
        st[0] += a; st[1] += b; st[2] += c; st[3] += d;                        \
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;                        \
    } while (0)

/*
 * AVX-512VL 版轮函数：状态放 xmm 低 64 位，Σ/Ch/Maj 各一条 vpternlogq 收尾，
 * 每轮约 16 条运算（标量版 24 条），关键路径 4 拍。
 * V_BAR 阻止编译器重排加法、把早已就绪的 h+W+K 挪到关键路径上。
 */
#define V_BAR(v) __asm__("" : "+v"(v))
#define V_SIG(v, r0, r1, r2)                                                   \
    _mm_ternarylogic_epi64(_mm_ror_epi64(v, r0), _mm_ror_epi64(v, r1),         \
                           _mm_ror_epi64(v, r2), 0x96)
#define V_RND(a, b, c, d, e, f, g, h, P)                                       \
    do {                                                                       \
        h = _mm_add_epi64(h, _mm_set1_epi64x((long long)(P)));                 \
        V_BAR(h);                                                              \
        h = _mm_add_epi64(h, _mm_ternarylogic_epi64(e, f, g, 0xCA));           \
        V_BAR(h);                                                              \
        h = _mm_add_epi64(h, V_SIG(e, 14, 18, 41));                            \
        V_BAR(h);                                                              \
        d = _mm_add_epi64(d, h);                                               \
        h = _mm_add_epi64(h, _mm_ternarylogic_epi64(a, b, c, 0xE8));           \
        V_BAR(h);                                                              \
        h = _mm_add_epi64(h, V_SIG(a, 28, 34, 39));                            \
    } while (0)
#define V_RND8(q, s)                                                           \
    do {                                                                       \
        V_RND(a, b, c, d, e, f, g, h, (q)[0]);                                 \
        V_RND(h, a, b, c, d, e, f, g, (q)[1]);                                 \
        V_RND(g, h, a, b, c, d, e, f, (q)[(s)]);                               \
        V_RND(f, g, h, a, b, c, d, e, (q)[(s) + 1]);                           \
        V_RND(e, f, g, h, a, b, c, d, (q)[2 * (s)]);                           \
        V_RND(d, e, f, g, h, a, b, c, (q)[2 * (s) + 1]);                       \
        V_RND(c, d, e, f, g, h, a, b, (q)[3 * (s)]);                           \
        V_RND(b, c, d, e, f, g, h, a, (q)[3 * (s) + 1]);                       \
    } while (0)
#define V_ROUNDS16(WKP, STRIDE)                                                \
    do {                                                                       \
        const uint64_t *q_ = (WKP);                                            \
        V_RND8(q_, (STRIDE) / 8);                                              \
        V_RND8(q_ + (STRIDE) / 2, (STRIDE) / 8);                               \
    } while (0)
#define V_DECL __m128i a, b, c, d, e, f, g, h
#define V_GET(i) _mm_loadl_epi64((const __m128i *)(const void *)(st + (i)))
#define V_PUT(i, v)                                                            \
    _mm_storel_epi64((__m128i *)(void *)(st + (i)), _mm_add_epi64(v, V_GET(i)))
#define V_LOAD()                                                               \
    do {                                                                       \
        a = V_GET(0); b = V_GET(1); c = V_GET(2); d = V_GET(3);                \
        e = V_GET(4); f = V_GET(5); g = V_GET(6); h = V_GET(7);                \
    } while (0)
#define V_ADD()                                                                \
    do {                                                                       \
        V_PUT(0, a); V_PUT(1, b); V_PUT(2, c); V_PUT(3, d);                    \
        V_PUT(4, e); V_PUT(5, f); V_PUT(6, g); V_PUT(7, h);                    \
    } while (0)

/* X0 = W[t-16..]，X1 含 W[t-15]，X4/X5 含 W[t-7]，X7 = W[t-2..] */
#define SCHED(P, X0, X1, X4, X5, X7)                                           \
    X0 = P##_ADD(P##_ADD(X0, P##_ALIGN(X5, X4)),                               \
                 P##_ADD(P##_S0(P##_ALIGN(X1, X0)), P##_S1(X7)))

#define STORE_WK(P, NB, i, X)                                                  \
    P##_STORE(wk + 2 * (NB) * (i), P##_ADD(X, P##_K(K512X + 2 * (i))))

#define STORE8(P, NB, r)                                                       \
    do {                                                                       \
        STORE_WK(P, NB, 8 * (r) + 0, w0); STORE_WK(P, NB, 8 * (r) + 1, w1);    \
        STORE_WK(P, NB, 8 * (r) + 2, w2); STORE_WK(P, NB, 8 * (r) + 3, w3);    \
        STORE_WK(P, NB, 8 * (r) + 4, w4); STORE_WK(P, NB, 8 * (r) + 5, w5);    \
        STORE_WK(P, NB, 8 * (r) + 6, w6); STORE_WK(P, NB, 8 * (r) + 7, w7);    \
    } while (0)

#define DEFINE_BLOCKS(NAME, TARGET, P, R, VT, NB)                              \
    __attribute__((target(TARGET), noinline))                                  \
    static void NAME(uint64_t st[8], const uint8_t *p, size_t n)               \
    {                                                                          \
        uint64_t wk_raw[80 * (NB) + 8];                                        \
        /* 手动对齐：Win64 上 GCC 不保证栈变量 32/64 字节对齐 */                               \
        uint64_t *wk = (uint64_t *)(((uintptr_t)wk_raw + 63) & ~(uintptr_t)63);\
        R##_DECL;                                                              \
        int r, k;                                                              \
                                                                               \
        for (; n >= (NB); n -= (NB), p += 128 * (NB)) {                        \
            VT w0 = P##_LOAD(p), w1 = P##_LOAD(p + 16);                        \
            VT w2 = P##_LOAD(p + 32), w3 = P##_LOAD(p + 48);                   \
            VT w4 = P##_LOAD(p + 64), w5 = P##_LOAD(p + 80);                   \
            VT w6 = P##_LOAD(p + 96), w7 = P##_LOAD(p + 112);                  \
                                                                               \
            R##_LOAD();                                                        \
            STORE8(P, NB, 0);                                                  \
            R##_ROUNDS16(wk, 16 * (NB));                                       \
            for (r = 1; r < 5; r++) {                                          \
                SCHED(P, w0, w1, w4, w5, w7);                                  \
                SCHED(P, w1, w2, w5, w6, w0);                                  \
                SCHED(P, w2, w3, w6, w7, w1);                                  \
                SCHED(P, w3, w4, w7, w0, w2);                                  \
                SCHED(P, w4, w5, w0, w1, w3);                                  \
                SCHED(P, w5, w6, w1, w2, w4);                                  \
                SCHED(P, w6, w7, w2, w3, w5);                                  \
                SCHED(P, w7, w0, w3, w4, w6);                                  \
                STORE8(P, NB, r);                                              \
                R##_ROUNDS16(wk + 16 * (NB) * r, 16 * (NB));                   \
            }                                                                  \
            R##_ADD();                                                         \
            for (k = 1; k < (NB); k++) {                                       \
                R##_LOAD();                                                    \
                for (r = 0; r < 5; r++)                                        \
                    R##_ROUNDS16(wk + 16 * (NB) * r + 2 * k, 16 * (NB));       \
                R##_ADD();                                                     \
            }                                                                  \
        }                                                                      \
        cl_secure_zero(wk_raw, sizeof(wk_raw));                                \
    }

#define BSWAP128 _mm_set_epi64x(0x08090a0b0c0d0e0fLL, 0x0001020304050607LL)
#define LD128(p) _mm_loadu_si128((const __m128i *)(const void *)(p))

/* ---- AVX2：移位合成旋转 ---- */
#define ROR8_128 _mm_set_epi64x(0x080f0e0d0c0b0a09LL, 0x0007060504030201LL)

#define A1_LOAD(p) _mm_shuffle_epi8(LD128(p), BSWAP128)
#define A1_STORE(p, v) _mm_storeu_si128((__m128i *)(void *)(p), v)
#define A1_K(p) LD128(p)
#define A1_ADD _mm_add_epi64
#define A1_ALIGN(hi, lo) _mm_alignr_epi8(hi, lo, 8)
#define A1_X3(u, v, w) _mm_xor_si128(_mm_xor_si128(u, v), w)
#define A1_ROR(v, n) _mm_xor_si128(_mm_srli_epi64(v, n), _mm_slli_epi64(v, 64 - (n)))
#define A1_S0(v) __extension__({ __m128i v_ = (v);                             \
    A1_X3(A1_ROR(v_, 1), _mm_shuffle_epi8(v_, ROR8_128), _mm_srli_epi64(v_, 7)); })
#define A1_S1(v) A1_X3(A1_ROR(v, 19), A1_ROR(v, 61), _mm_srli_epi64(v, 6))

#define A2_LOAD(p) _mm256_shuffle_epi8(_mm256_inserti128_si256(                \
    _mm256_castsi128_si256(LD128(p)), LD128((p) + 128), 1),                    \
    _mm256_broadcastsi128_si256(BSWAP128))
#define A2_STORE(p, v) _mm256_storeu_si256((__m256i *)(void *)(p), v)
#define A2_K(p) _mm256_broadcastsi128_si256(LD128(p))
#define A2_ADD _mm256_add_epi64
#define A2_ALIGN(hi, lo) _mm256_alignr_epi8(hi, lo, 8)
#define A2_X3(u, v, w) _mm256_xor_si256(_mm256_xor_si256(u, v), w)
#define A2_ROR(v, n) _mm256_xor_si256(_mm256_srli_epi64(v, n), _mm256_slli_epi64(v, 64 - (n)))
#define A2_S0(v) __extension__({ __m256i v_ = (v);                             \
    A2_X3(A2_ROR(v_, 1), _mm256_shuffle_epi8(v_,                               \
        _mm256_broadcastsi128_si256(ROR8_128)), _mm256_srli_epi64(v_, 7)); })
#define A2_S1(v) A2_X3(A2_ROR(v, 19), A2_ROR(v, 61), _mm256_srli_epi64(v, 6))

/* ---- AVX-512：vprorq + vpternlogq ---- */
#define Z1_LOAD A1_LOAD
#define Z1_STORE A1_STORE
#define Z1_K A1_K
#define Z1_ADD A1_ADD
#define Z1_ALIGN A1_ALIGN
#define Z1_S0(v) __extension__({ __m128i v_ = (v); _mm_ternarylogic_epi64(     \
    _mm_ror_epi64(v_, 1), _mm_ror_epi64(v_, 8), _mm_srli_epi64(v_, 7), 0x96); })
#define Z1_S1(v) _mm_ternarylogic_epi64(                                       \
    _mm_ror_epi64(v, 19), _mm_ror_epi64(v, 61), _mm_srli_epi64(v, 6), 0x96)

#define Z2_LOAD A2_LOAD
#define Z2_STORE A2_STORE
#define Z2_K A2_K
#define Z2_ADD A2_ADD
#define Z2_ALIGN A2_ALIGN
#define Z2_S0(v) __extension__({ __m256i v_ = (v); _mm256_ternarylogic_epi64(  \
    _mm256_ror_epi64(v_, 1), _mm256_ror_epi64(v_, 8),                          \
    _mm256_srli_epi64(v_, 7), 0x96); })
#define Z2_S1(v) _mm256_ternarylogic_epi64(                                    \
    _mm256_ror_epi64(v, 19), _mm256_ror_epi64(v, 61),                          \
    _mm256_srli_epi64(v, 6), 0x96)

#define T_AVX2 "avx2,bmi2,bmi"
#define T_AVX512 "avx2,bmi2,bmi,avx512f,avx512vl,avx512bw,avx512dq"

DEFINE_BLOCKS(blocks_avx2_x1, T_AVX2, A1, S, __m128i, 1)
DEFINE_BLOCKS(blocks_avx2_x2, T_AVX2, A2, S, __m256i, 2)
DEFINE_BLOCKS(blocks_avx512_x1, T_AVX512, Z1, V, __m128i, 1)
DEFINE_BLOCKS(blocks_avx512_x2, T_AVX512, Z2, V, __m256i, 2)

void cl_sha512_blocks_avx2(uint64_t state[8], const uint8_t *data, size_t nblocks)
{
    size_t m = nblocks & ~(size_t)1;

    if (m)
        blocks_avx2_x2(state, data, m);
    if (nblocks & 1)
        blocks_avx2_x1(state, data + 128 * m, 1);
}

void cl_sha512_blocks_avx512(uint64_t state[8], const uint8_t *data, size_t nblocks)
{
    size_t m = nblocks & ~(size_t)1;

    if (m)
        blocks_avx512_x2(state, data, m);
    if (nblocks & 1)
        blocks_avx512_x1(state, data + 128 * m, 1);
}

#else
typedef int cl_sha512_x86_empty_tu;
#endif
