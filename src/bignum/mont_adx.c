/*
 * 256-bit Montgomery 乘法：优先 MULX+ADX 汇编，否则 4×64 CIOS（__int128）。
 * RSA 半模/全模：__int128 CIOS（-mbmi2 编译，编译器可吐 MULX）。
 */
#include "bignum/mont_adx.h"
#include "bignum/mont_inline.h"
#include "common/cpu.h"

#include <string.h>

#if ((defined(__x86_64__) || defined(_M_X64)) || defined(__aarch64__)) && \
    (defined(__GNUC__) || defined(__clang__))
/* cl_mont_mul256_adx：x86_64 在 mont_x64.S；aarch64 在 mont_arm64.S */
#if !((defined(__x86_64__) || defined(_M_X64)) && \
      (defined(__GNUC__) || defined(__clang__)))
void cl_mont_mul1024_adx(uint64_t r[16], const uint64_t a[16],
                         const uint64_t b[16], const uint64_t m[16],
                         uint64_t n0, int almost)
{
    (void)r;
    (void)a;
    (void)b;
    (void)m;
    (void)n0;
    (void)almost;
}

void cl_mont_mul2048_adx(uint64_t r[32], const uint64_t a[32],
                         const uint64_t b[32], const uint64_t m[32],
                         uint64_t n0, int almost)
{
    (void)r;
    (void)a;
    (void)b;
    (void)m;
    (void)n0;
    (void)almost;
}
#endif
#else
void cl_mont_mul256_adx(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0)
{
    (void)r;
    (void)a;
    (void)b;
    (void)m;
    (void)n0;
}

void cl_mont_mul1024_adx(uint64_t r[16], const uint64_t a[16],
                         const uint64_t b[16], const uint64_t m[16],
                         uint64_t n0, int almost)
{
    (void)r;
    (void)a;
    (void)b;
    (void)m;
    (void)n0;
    (void)almost;
}

void cl_mont_mul2048_adx(uint64_t r[32], const uint64_t a[32],
                         const uint64_t b[32], const uint64_t m[32],
                         uint64_t n0, int almost)
{
    (void)r;
    (void)a;
    (void)b;
    (void)m;
    (void)n0;
    (void)almost;
}
#endif

int cl_mont_mul256_adx_available(void)
{
    if (cl_cpu_soft_forced())
        return 0;
#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
    {
        uint32_t f = cl_cpu_features();
        return ((f & CL_CPU_BMI2) && (f & CL_CPU_ADX)) ? 1 : 0;
    }
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__))
    /*
     * mont_arm64.S 正确但慢于 always_inline CIOS（调用/callee-saved 约占 15–20%）。
     * 默认关掉，热路径走 mont_inline.h；需要对比时编译加 -DCRYPTOLIB_ARM64_MONT_ASM。
     */
#if defined(CRYPTOLIB_ARM64_MONT_ASM)
    return 1;
#else
    return 0;
#endif
#else
    return 0;
#endif
}

const char *cl_mont_accel_name(void)
{
    uint32_t f;

    if (cl_cpu_soft_forced())
        return NULL;
    f = cl_cpu_features();
#if (defined(__x86_64__) || defined(_M_X64))
    if (f & CL_CPU_AVX512IFMA)
        return "AVX512-IFMA";
    if ((f & CL_CPU_BMI2) && (f & CL_CPU_ADX))
        return "ADX";
#elif defined(__aarch64__)
    (void)f;
#if defined(CRYPTOLIB_ARM64_MONT_ASM)
    return "arm64-mont";
#else
    return NULL;
#endif
#else
    (void)f;
#endif
    return NULL;
}

int cl_mont_mul1024_adx_available(void)
{
    /* 仅 x86 有 1024/2048 汇编；aarch64 只有 256 */
#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
    return cl_mont_mul256_adx_available();
#else
    return 0;
#endif
}

int cl_mont_mul2048_adx_available(void)
{
    return cl_mont_mul1024_adx_available();
}

static uint64_t load_u64_le32(const uint32_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 32);
}

static void store_u64_le32(uint32_t *p, uint64_t v)
{
    p[0] = (uint32_t)v;
    p[1] = (uint32_t)(v >> 32);
}

uint64_t cl_mont_n0_u64(uint64_t m0)
{
    uint64_t x = m0;

    x *= 2 - m0 * x;
    x *= 2 - m0 * x;
    x *= 2 - m0 * x;
    x *= 2 - m0 * x;
    x *= 2 - m0 * x;
    return 0 - x;
}

#if !(defined(__GNUC__) || defined(__clang__))
static void cond_sub_u64_4(uint64_t r[4], const uint64_t t[5],
                           const uint64_t m[4])
{
    uint64_t diff[4];
    uint64_t borrow = 0;
    int ge;
    int i;

    ge = (t[4] != 0);
    if (!ge) {
        for (i = 3; i >= 0; i--) {
            if (t[i] != m[i]) {
                ge = t[i] > m[i];
                break;
            }
        }
        if (i < 0)
            ge = 1;
    }

    if (!ge) {
        for (i = 0; i < 4; i++)
            r[i] = t[i];
        return;
    }

    borrow = 0;
    for (i = 0; i < 4; i++) {
        unsigned __int128 v =
            (unsigned __int128)t[i] - m[i] - borrow;
        diff[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }
    for (i = 0; i < 4; i++)
        r[i] = diff[i];
}

#define MONT4_STEP(bi)                                                         \
    do {                                                                       \
        unsigned __int128 c_, s_;                                              \
        uint64_t u_;                                                           \
        s_ = (unsigned __int128)t0 + (unsigned __int128)a[0] * (bi);           \
        t0 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t1 + (unsigned __int128)a[1] * (bi) + c_;      \
        t1 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t2 + (unsigned __int128)a[2] * (bi) + c_;      \
        t2 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t3 + (unsigned __int128)a[3] * (bi) + c_;      \
        t3 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t4 + c_;                                       \
        t4 = (uint64_t)s_;                                                     \
        t5 = (uint64_t)(s_ >> 64);                                             \
        u_ = t0 * n0;                                                          \
        s_ = (unsigned __int128)t0 + (unsigned __int128)u_ * m[0];             \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t1 + (unsigned __int128)u_ * m[1] + c_;        \
        t0 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t2 + (unsigned __int128)u_ * m[2] + c_;        \
        t1 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t3 + (unsigned __int128)u_ * m[3] + c_;        \
        t2 = (uint64_t)s_;                                                     \
        c_ = s_ >> 64;                                                         \
        s_ = (unsigned __int128)t4 + c_;                                       \
        t3 = (uint64_t)s_;                                                     \
        t4 = (uint64_t)((unsigned __int128)t5 + (s_ >> 64));                   \
        t5 = 0;                                                                \
    } while (0)
#endif

void cl_mont_mul4_c(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                    const uint64_t m[4], uint64_t n0)
{
#if defined(__GNUC__) || defined(__clang__)
    cl_mont_mul4_inline(r, a, b, m, n0);
#else
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0, t5 = 0;
    uint64_t t[5];

    MONT4_STEP(b[0]);
    MONT4_STEP(b[1]);
    MONT4_STEP(b[2]);
    MONT4_STEP(b[3]);

    t[0] = t0;
    t[1] = t1;
    t[2] = t2;
    t[3] = t3;
    t[4] = t4;
    cond_sub_u64_4(r, t, m);
#undef MONT4_STEP
#endif
}

void cl_mont_mul256_u64(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                        const uint64_t m[4], uint64_t n0)
{
    if (cl_mont_mul256_adx_available())
        cl_mont_mul256_adx(r, a, b, m, n0);
    else
        cl_mont_mul4_c(r, a, b, m, n0);
}

#if !defined(__GNUC__) && !defined(__clang__)
void cl_mont_sqr256_u64(uint64_t r[4], const uint64_t a[4], const uint64_t m[4],
                        uint64_t n0)
{
    cl_mont_mul256_u64(r, a, a, m, n0);
}
#endif

void cl_mont_mul256(uint32_t r[8], const uint32_t a[8], const uint32_t b[8],
                    const uint32_t m[8], uint64_t n0)
{
    uint64_t A[4], B[4], M[4], R[4];
    int i;

    for (i = 0; i < 4; i++) {
        A[i] = load_u64_le32(a + 2 * i);
        B[i] = load_u64_le32(b + 2 * i);
        M[i] = load_u64_le32(m + 2 * i);
    }
    cl_mont_mul256_u64(R, A, B, M, n0);
    for (i = 0; i < 4; i++)
        store_u64_le32(r + 2 * i, R[i]);
}

void cl_mont_sqr256(uint32_t r[8], const uint32_t a[8], const uint32_t m[8],
                    uint64_t n0)
{
    cl_mont_mul256(r, a, a, m, n0);
}

#define CL_MONT_U64_MAX 64

static void cond_sub_u64_n(uint64_t *r, const uint64_t *t, const uint64_t *m,
                           int n)
{
    uint64_t diff[CL_MONT_U64_MAX];
    uint64_t borrow = 0;
    int ge;
    int i;

    ge = (t[n] != 0);
    if (!ge) {
        for (i = n - 1; i >= 0; i--) {
            if (t[i] != m[i]) {
                ge = t[i] > m[i];
                break;
            }
        }
        if (i < 0)
            ge = 1;
    }
    if (!ge) {
        for (i = 0; i < n; i++)
            r[i] = t[i];
        return;
    }
    for (i = 0; i < n; i++) {
        unsigned __int128 v = (unsigned __int128)t[i] - m[i] - borrow;
        diff[i] = (uint64_t)v;
        borrow = (uint64_t)(v >> 64) ? 1u : 0u;
    }
    for (i = 0; i < n; i++)
        r[i] = diff[i];
}

#if defined(__clang__)
#define CL_MONT_UNROLL _Pragma("clang loop unroll(full)")
#elif defined(__GNUC__)
#define CL_MONT_UNROLL _Pragma("GCC unroll 32")
#else
#define CL_MONT_UNROLL
#endif

/* 内层 j 循环按固定 n 展开：RSA-1024/2048、P-384/521 热路径 */
#define MONT_INNER_MUL(n)                                                      \
    do {                                                                       \
        int j_;                                                                \
        c = 0;                                                                 \
        CL_MONT_UNROLL                                                         \
        for (j_ = 0; j_ < (n); j_++) {                                         \
            s = (unsigned __int128)t[j_] + (unsigned __int128)a[j_] * bi + c;  \
            t[j_] = (uint64_t)s;                                               \
            c = s >> 64;                                                       \
        }                                                                      \
        s = (unsigned __int128)t[(n)] + c;                                     \
        t[(n)] = (uint64_t)s;                                                  \
        t[(n) + 1] = (uint64_t)(s >> 64);                                      \
        u = t[0] * n0;                                                         \
        c = 0;                                                                 \
        s = (unsigned __int128)t[0] + (unsigned __int128)u * m[0];             \
        c = s >> 64;                                                           \
        CL_MONT_UNROLL                                                         \
        for (j_ = 1; j_ < (n); j_++) {                                         \
            s = (unsigned __int128)t[j_] + (unsigned __int128)u * m[j_] + c;   \
            t[j_ - 1] = (uint64_t)s;                                           \
            c = s >> 64;                                                       \
        }                                                                      \
        s = (unsigned __int128)t[(n)] + c;                                     \
        t[(n) - 1] = (uint64_t)s;                                              \
        t[(n)] = (uint64_t)((unsigned __int128)t[(n) + 1] + (s >> 64));       \
        t[(n) + 1] = 0;                                                        \
    } while (0)

static void mont_mul_u64_n_fixed(uint64_t *r, const uint64_t *a,
                                 const uint64_t *b, const uint64_t *m, int n,
                                 uint64_t n0, int almost)
{
    uint64_t t[CL_MONT_U64_MAX + 2];
    int i;

    memset(t, 0, sizeof(uint64_t) * (size_t)(n + 2));
    for (i = 0; i < n; i++) {
        uint64_t bi = b[i];
        uint64_t u;
        unsigned __int128 c, s;

        switch (n) {
        case 6:
            MONT_INNER_MUL(6);
            break;
        case 9:
            MONT_INNER_MUL(9);
            break;
        case 16:
            MONT_INNER_MUL(16);
            break;
        case 24:
            MONT_INNER_MUL(24);
            break;
        case 32:
            MONT_INNER_MUL(32);
            break;
        default:
            return;
        }
    }
    if (almost && t[n] == 0) {
        for (i = 0; i < n; i++)
            r[i] = t[i];
        return;
    }
    cond_sub_u64_n(r, t, m, n);
}

#undef MONT_INNER_MUL

static void mont_mul_u64_n_ex(uint64_t *r, const uint64_t *a, const uint64_t *b,
                              const uint64_t *m, int n, uint64_t n0, int almost)
{
    uint64_t t[CL_MONT_U64_MAX + 2];
    int i, j;

#if defined(__GNUC__) || defined(__clang__)
    if (n == 6 && !almost) {
        cl_mont_mul6_inline(r, a, b, m, n0);
        return;
    }
#endif
    if (n == 6 || n == 9 || n == 16 || n == 24 || n == 32) {
        mont_mul_u64_n_fixed(r, a, b, m, n, n0, almost);
        return;
    }

    memset(t, 0, sizeof(uint64_t) * (size_t)(n + 2));
    for (i = 0; i < n; i++) {
        uint64_t bi = b[i];
        uint64_t u;
        unsigned __int128 c, s;

        c = 0;
        for (j = 0; j < n; j++) {
            s = (unsigned __int128)t[j] + (unsigned __int128)a[j] * bi + c;
            t[j] = (uint64_t)s;
            c = s >> 64;
        }
        s = (unsigned __int128)t[n] + c;
        t[n] = (uint64_t)s;
        t[n + 1] = (uint64_t)(s >> 64);

        u = t[0] * n0;
        c = 0;
        s = (unsigned __int128)t[0] + (unsigned __int128)u * m[0];
        c = s >> 64;
        for (j = 1; j < n; j++) {
            s = (unsigned __int128)t[j] + (unsigned __int128)u * m[j] + c;
            t[j - 1] = (uint64_t)s;
            c = s >> 64;
        }
        s = (unsigned __int128)t[n] + c;
        t[n - 1] = (uint64_t)s;
        t[n] = (uint64_t)((unsigned __int128)t[n + 1] + (s >> 64));
        t[n + 1] = 0;
    }
    if (almost && t[n] == 0) {
        for (i = 0; i < n; i++)
            r[i] = t[i];
        return;
    }
    cond_sub_u64_n(r, t, m, n);
}

static void mont_mul_u64_n(uint64_t *r, const uint64_t *a, const uint64_t *b,
                           const uint64_t *m, int n, uint64_t n0)
{
    mont_mul_u64_n_ex(r, a, b, m, n, n0, 0);
}

void cl_mont_mul_u64(uint64_t *r, const uint64_t *a, const uint64_t *b,
                     const uint64_t *m, int nw, uint64_t n0, int almost)
{
    if (r == NULL || a == NULL || b == NULL || m == NULL || nw <= 0 ||
        nw > CL_MONT_U64_MAX)
        return;
    if (nw == 16 && cl_mont_mul1024_adx_available()) {
        cl_mont_mul1024_adx(r, a, b, m, n0, almost);
        return;
    }
    if (nw == 32 && cl_mont_mul2048_adx_available()) {
        cl_mont_mul2048_adx(r, a, b, m, n0, almost);
        return;
    }
    mont_mul_u64_n_ex(r, a, b, m, nw, n0, almost);
}

void cl_mont_sqr_u64(uint64_t *r, const uint64_t *a, const uint64_t *m, int nw,
                     uint64_t n0, int almost)
{
    cl_mont_mul_u64(r, a, a, m, nw, n0, almost);
}

void cl_mont_red1_u64(uint64_t *r, const uint64_t *m, int nw)
{
    uint64_t t[CL_MONT_U64_MAX + 1];
    int i;

    if (r == NULL || m == NULL || nw <= 0 || nw > CL_MONT_U64_MAX)
        return;
    for (i = 0; i < nw; i++)
        t[i] = r[i];
    t[nw] = 0;
    cond_sub_u64_n(r, t, m, nw);
}

void cl_mont_mul_u32_via64_m64(uint32_t *r, const uint32_t *a,
                               const uint32_t *b, const uint64_t *m64, int n32,
                               uint64_t n0)
{
    uint64_t A[CL_MONT_U64_MAX], B[CL_MONT_U64_MAX], R[CL_MONT_U64_MAX];
    int nw = n32 / 2;
    int i;

    if (nw <= 0 || nw > CL_MONT_U64_MAX || (n32 & 1) != 0 || m64 == NULL)
        return;

    for (i = 0; i < nw; i++) {
        A[i] = load_u64_le32(a + 2 * i);
        B[i] = load_u64_le32(b + 2 * i);
    }
    if (nw == 16 && cl_mont_mul1024_adx_available())
        cl_mont_mul1024_adx(R, A, B, m64, n0, 0);
    else
        mont_mul_u64_n(R, A, B, m64, nw, n0);
    for (i = 0; i < nw; i++)
        store_u64_le32(r + 2 * i, R[i]);
}

void cl_mont_mul_u32_via64(uint32_t *r, const uint32_t *a, const uint32_t *b,
                           const uint32_t *m, int n32, uint64_t n0)
{
    uint64_t M[CL_MONT_U64_MAX];
    int nw = n32 / 2;
    int i;

    if (nw <= 0 || nw > CL_MONT_U64_MAX || (n32 & 1) != 0)
        return;
    for (i = 0; i < nw; i++)
        M[i] = load_u64_le32(m + 2 * i);
    cl_mont_mul_u32_via64_m64(r, a, b, M, n32, n0);
}
