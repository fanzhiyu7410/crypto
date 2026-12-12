/*
 * 256-bit Montgomery 乘法：优先 MULX+ADX 汇编，否则 4×64 CIOS（__int128）。
 * RSA 半模/全模：__int128 CIOS（-mbmi2 编译，编译器可吐 MULX）。
 */
#include "bignum/mont_adx.h"
#include "common/cpu.h"

#include <string.h>

#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
/* cl_mont_mul256_adx / cl_mont_mul1024_adx 在 mont_*.S */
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
}
#endif

int cl_mont_mul256_adx_available(void)
{
#if (defined(__x86_64__) || defined(_M_X64)) && \
    (defined(__GNUC__) || defined(__clang__))
    uint32_t f = cl_cpu_features();
    return ((f & CL_CPU_BMI2) && (f & CL_CPU_ADX)) ? 1 : 0;
#else
    return 0;
#endif
}

int cl_mont_mul1024_adx_available(void)
{
    return cl_mont_mul256_adx_available();
}

int cl_mont_mul2048_adx_available(void)
{
    return cl_mont_mul256_adx_available();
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

void cl_mont_mul4_c(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                    const uint64_t m[4], uint64_t n0)
{
    uint64_t t[6];
    int i, j;

    memset(t, 0, sizeof(t));
    for (i = 0; i < 4; i++) {
        uint64_t bi = b[i];
        uint64_t u;
        unsigned __int128 c, s;

        c = 0;
        for (j = 0; j < 4; j++) {
            s = (unsigned __int128)t[j] + (unsigned __int128)a[j] * bi + c;
            t[j] = (uint64_t)s;
            c = s >> 64;
        }
        s = (unsigned __int128)t[4] + c;
        t[4] = (uint64_t)s;
        t[5] = (uint64_t)(s >> 64);

        u = t[0] * n0;
        c = 0;
        s = (unsigned __int128)t[0] + (unsigned __int128)u * m[0];
        c = s >> 64;
        for (j = 1; j < 4; j++) {
            s = (unsigned __int128)t[j] + (unsigned __int128)u * m[j] + c;
            t[j - 1] = (uint64_t)s;
            c = s >> 64;
        }
        s = (unsigned __int128)t[4] + c;
        t[3] = (uint64_t)s;
        t[4] = (uint64_t)((unsigned __int128)t[5] + (s >> 64));
        t[5] = 0;
    }

    cond_sub_u64_4(r, t, m);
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

static void mont_mul_u64_n_ex(uint64_t *r, const uint64_t *a, const uint64_t *b,
                              const uint64_t *m, int n, uint64_t n0, int almost)
{
    uint64_t t[CL_MONT_U64_MAX + 2];
    int i, j;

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
