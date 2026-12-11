/*
 * 差分测试：
 *   1) 1024 位 16×u64 ↔ 20×52 位肢互转可逆
 *   2) AVX512-IFMA 52 位肢模乘 vs __int128 标量参考
 *   3) MULX+ADX 1024 位模乘 vs C CIOS（用 CPU override 取得纯 C 路径）
 *   4) 1024 位模幂：IFMA 驱动 vs C 驱动
 */
#include "bignum/bignum.h"
#include "bignum/mont_adx.h"
#include "bignum/mont_ifma.h"
#include "common/cpu.h"

#include <stdio.h>
#include <string.h>

static uint64_t splitmix64(uint64_t *s)
{
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static int g_fails;

static void fail(const char *what, int trial)
{
    if (g_fails < 5)
        printf("FAIL %s trial=%d\n", what, trial);
    g_fails++;
}

/* 随机 bits 位数（最高位必为 1） */
static void rand_bits(uint64_t x[16], uint64_t *rng, int bits)
{
    int i;

    for (i = 0; i < 16; i++)
        x[i] = splitmix64(rng);
    for (i = 0; i < 16; i++) {
        int lo = 64 * i;

        if (lo >= bits)
            x[i] = 0;
        else if (lo + 64 > bits)
            x[i] &= (1ULL << (bits - lo)) - 1;
    }
    x[(bits - 1) / 64] |= 1ULL << ((bits - 1) % 64);
}

static int bitlen_1024(const uint64_t x[16])
{
    int i;

    for (i = 15; i >= 0; i--) {
        if (x[i] != 0) {
            int b = 0;
            uint64_t v = x[i];

            while (v != 0) {
                b++;
                v >>= 1;
            }
            return 64 * i + b;
        }
    }
    return 0;
}

static void rand_below(uint64_t x[16], const uint64_t m[16], uint64_t *rng)
{
    rand_bits(x, rng, bitlen_1024(m) - 1); /* 必 < m */
}

static void test_to52_roundtrip(void)
{
    uint64_t rng = 0x1234ULL;
    int t, i;

    for (t = 0; t < 2000; t++) {
        uint64_t a[16], b[16], l[CL_IFMA_LIMBS];

        rand_bits(a, &rng, 1024 - (t % 3) * 137);
        cl_ifma_to52(l, a);
        for (i = 0; i < CL_IFMA_LIMBS; i++) {
            if (l[i] > 0xFFFFFFFFFFFFFULL) {
                fail("to52 limb range", t);
                break;
            }
        }
        memset(b, 0, sizeof(b));
        cl_ifma_from52(b, l);
        if (memcmp(a, b, sizeof(a)) != 0)
            fail("to52/from52 roundtrip", t);
    }
}

static void test_ifma_vs_scalar(void)
{
    uint64_t rng = 0xBEEF1234ULL;
    int t, i, variant;

    for (t = 0; t < 3000; t++) {
        uint64_t m64[16], a64[16], b64[16];
        uint64_t m52[CL_IFMA_LIMBS], a52[CL_IFMA_LIMBS], b52[CL_IFMA_LIMBS];
        uint64_t rv[CL_IFMA_LIMBS], rs[CL_IFMA_LIMBS];
        uint64_t n0;
        int bits = 1024 - (t % 5) * 97;

        rand_bits(m64, &rng, bits < 512 ? 512 : bits);
        m64[0] |= 1ULL;
        rand_below(a64, m64, &rng);
        rand_below(b64, m64, &rng);

        variant = t % 6;
        if (variant == 1) {
            memset(a64, 0, sizeof(a64));
        } else if (variant == 2) {
            for (i = 0; i < 16; i++)
                a64[i] = ~m64[i] >> 1;
            memcpy(b64, a64, sizeof(b64));
        } else if (variant == 3) {
            memset(a64, 0, sizeof(a64));
            a64[0] = 1;
        } else if (variant == 4) {
            for (i = 8; i < 16; i++)
                a64[i] = 0;
        } else if (variant == 5) {
            for (i = 0; i < 15; i++)
                b64[i] = 0;
        }

        cl_ifma_to52(m52, m64);
        cl_ifma_to52(a52, a64);
        cl_ifma_to52(b52, b64);
        n0 = cl_ifma_n0_52(cl_mont_n0_u64(m64[0]));

        cl_ifma_mul52_c(rs, a52, b52, m52, n0);
        cl_ifma_mul52(rv, a52, b52, m52, n0, 1);
        if (memcmp(rs, rv, sizeof(rs)) != 0) {
            fail("ifma52 vs scalar", t);
            if (g_fails <= 2) {
                for (i = 0; i < CL_IFMA_LIMBS; i++)
                    if (rs[i] != rv[i])
                        printf("  [%2d] C=%013llx IFMA=%013llx\n", i,
                               (unsigned long long)rs[i],
                               (unsigned long long)rv[i]);
            }
        }
    }
}

static void test_adx_vs_c(void)
{
    uint64_t rng = 0xC0FFEEULL;
    uint64_t a[16], b[16], m[16], rc[16], ra[16];
    uint64_t n0;
    int t, i, almost;

    if (!cl_mont_mul1024_adx_available()) {
        printf("ADX unavailable — skip adx/c\n");
        return;
    }
    for (t = 0; t < 1024; t++) {
        rand_bits(m, &rng, 1024);
        m[0] |= 1ULL;
        rand_below(a, m, &rng);
        rand_below(b, m, &rng);
        n0 = cl_mont_n0_u64(m[0]);
        for (almost = 0; almost <= 1; almost++) {
            cl_cpu_features_override(1, 0); /* 强制 C 参考 */
            cl_mont_mul_u64(rc, a, b, m, 16, n0, almost);
            cl_cpu_features_override(0, 0);
            memset(ra, 0, sizeof(ra));
            cl_mont_mul1024_adx(ra, a, b, m, n0, almost);
            /*
             * ADX 内核对 t >= m 的少数输入会返回未约减的 T（仍 < 2^1024、
             * 与真实结果模 m 同余），C 参考则总是完全约减；这里统一收一次。
             */
            cl_mont_red1_u64(rc, m, 16);
            cl_mont_red1_u64(ra, m, 16);
            if (memcmp(rc, ra, sizeof(rc)) != 0) {
                fail("adx vs C", t);
                printf("almost=%d\n", almost);
                for (i = 0; i < 16; i++)
                    printf("  a=%016llx b=%016llx m=%016llx C=%016llx ASM=%016llx\n",
                           (unsigned long long)a[i], (unsigned long long)b[i],
                           (unsigned long long)m[i], (unsigned long long)rc[i],
                           (unsigned long long)ra[i]);
                return;
            }
        }
    }
}

static void test_modexp(void)
{
    uint64_t rng = 0x5EED5EEDULL;
    uint64_t m64[16];
    int t, i;

    for (t = 0; t < 24; t++) {
        Bn m, base, exp, r1, r2;
        Mont ctx;

        rand_bits(m64, &rng, 1024);
        m64[0] |= 1ULL;
        if (t == 0) {
            for (i = 0; i < 16; i++)
                m64[i] = ~0ULL; /* 全 1 模数 */
        }
        if (t == 1) {
            for (i = 1; i < 16; i++)
                m64[i] = 0;
            m64[0] = 0xC000000000000001ULL; /* 64 位奇模数 */
        }

        bn_init(&m);
        for (i = 0; i < 16; i++) {
            m.limb[2 * i] = (uint32_t)m64[i];
            m.limb[2 * i + 1] = (uint32_t)(m64[i] >> 32);
        }
        m.n = 32;
        while (m.n > 0 && m.limb[m.n - 1] == 0)
            m.n--;

        if (mont_init(&ctx, &m) != CryptoOK) {
            fail("mont_init", t);
            continue;
        }
        if (ctx.mod_u64_n != 16) {
            printf("skip: mod_u64_n=%d (t=%d)\n", ctx.mod_u64_n, t);
            continue;
        }

        bn_random_below(&base, &m);
        bn_random_below(&exp, &m);

        cl_cpu_features_override(1, 0);
        bn_mod_exp_mont(&r1, &base, &exp, &ctx);
        cl_cpu_features_override(0, 0);
        bn_mod_exp_mont(&r2, &base, &exp, &ctx);

        if (bn_cmp(&r1, &r2) != 0)
            fail("modexp ifma vs C", t);
    }
}

static void test_ifma_x2(void)
{
    uint64_t rng = 0x1234ABCDULL;
    int t, i;

    for (t = 0; t < 1500; t++) {
        uint64_t m1[16], m2[16], a1[16], b1[16], a2[16], b2[16];
        uint64_t M1[CL_IFMA_LIMBS], M2[CL_IFMA_LIMBS];
        uint64_t A1[CL_IFMA_LIMBS], B1[CL_IFMA_LIMBS];
        uint64_t A2[CL_IFMA_LIMBS], B2[CL_IFMA_LIMBS];
        uint64_t r1[CL_IFMA_LIMBS], r2[CL_IFMA_LIMBS];
        uint64_t e1[CL_IFMA_LIMBS], e2[CL_IFMA_LIMBS];
        uint64_t n01, n02;

        rand_bits(m1, &rng, 1024);
        m1[0] |= 1;
        rand_bits(m2, &rng, 1024);
        m2[0] |= 1;
        rand_below(a1, m1, &rng);
        rand_below(b1, m1, &rng);
        rand_below(a2, m2, &rng);
        rand_below(b2, m2, &rng);
        if (t % 7 == 0) { /* 其中一条是平方 */
            memcpy(b1, a1, sizeof(b1));
            memcpy(b2, a2, sizeof(b2));
        }

        cl_ifma_to52(M1, m1);
        cl_ifma_to52(M2, m2);
        cl_ifma_to52(A1, a1);
        cl_ifma_to52(B1, b1);
        cl_ifma_to52(A2, a2);
        cl_ifma_to52(B2, b2);
        n01 = cl_ifma_n0_52(cl_mont_n0_u64(m1[0]));
        n02 = cl_ifma_n0_52(cl_mont_n0_u64(m2[0]));

        cl_ifma_mul52x2(r1, A1, B1, M1, n01, r2, A2, B2, M2, n02);
        cl_ifma_mul52_c(e1, A1, B1, M1, n01);
        cl_ifma_mul52_c(e2, A2, B2, M2, n02);
        if (memcmp(r1, e1, sizeof(r1)) != 0)
            fail("ifma52x2 stream1", t);
        if (memcmp(r2, e2, sizeof(r2)) != 0)
            fail("ifma52x2 stream2", t);
        for (i = 0; i < CL_IFMA_LIMBS; i++)
            if (r1[i] > 0xFFFFFFFFFFFFFULL || r2[i] > 0xFFFFFFFFFFFFFULL) {
                fail("ifma52x2 limb range", t);
                break;
            }
    }
}

static void test_crt2(void)
{
    uint64_t rng = 0xFEEDFACEULL;
    int t, i;

    for (t = 0; t < 16; t++) {
        Bn m1, m2, b1, b2, e1, e2, r1, r2, c1, c2;
        Mont ctx1, ctx2;
        uint64_t raw[16];

        rand_bits(raw, &rng, 1024);
        raw[0] |= 1;
        bn_init(&m1);
        for (i = 0; i < 16; i++) {
            m1.limb[2 * i] = (uint32_t)raw[i];
            m1.limb[2 * i + 1] = (uint32_t)(raw[i] >> 32);
        }
        m1.n = 32;
        /* 第二条模数取满 1024 位，且与第一条互素大概率成立（RSA 场景） */
        rand_bits(raw, &rng, 1024);
        raw[0] |= 1;
        bn_init(&m2);
        for (i = 0; i < 16; i++) {
            m2.limb[2 * i] = (uint32_t)raw[i];
            m2.limb[2 * i + 1] = (uint32_t)(raw[i] >> 32);
        }
        m2.n = 32;

        if (mont_init(&ctx1, &m1) != CryptoOK ||
            mont_init(&ctx2, &m2) != CryptoOK) {
            fail("crt2 mont_init", t);
            continue;
        }
        if (ctx1.mod_u64_n != 16 || ctx2.mod_u64_n != 16)
            continue;

        bn_random_below(&b1, &m1);
        bn_random_below(&b2, &m2);
        bn_random_below(&e1, &m1);
        bn_random_below(&e2, &m2);

        cl_cpu_features_override(1, 0); /* C 参考：两条独立模幂 */
        bn_mod_exp_mont(&c1, &b1, &e1, &ctx1);
        bn_mod_exp_mont(&c2, &b2, &e2, &ctx2);
        cl_cpu_features_override(0, 0);

        bn_init(&r1);
        bn_init(&r2);
        if (bn_mod_exp_mont_crt2(&r1, &r2, &b1, &b2, &e1, &e2, &ctx1, &ctx2) !=
            CryptoOK) {
            fail("crt2 call", t);
            continue;
        }
        if (bn_cmp(&r1, &c1) != 0)
            fail("crt2 p^dp", t);
        if (bn_cmp(&r2, &c2) != 0)
            fail("crt2 q^dq", t);
    }
}

int main(void)
{
    uint32_t f = cl_cpu_features_native();

    printf("native features=%08lx ifma=%d adx=%d\n", (unsigned long)f,
           cl_mont_mul1024_ifma_available(), cl_mont_mul1024_adx_available());

    test_to52_roundtrip();
    test_ifma_vs_scalar();
    test_ifma_x2();
    test_adx_vs_c();
    test_modexp();
    test_crt2();

    if (g_fails == 0) {
        printf("OK to52 / ifma52 / adx / modexp 全部一致\n");
        return 0;
    }
    printf("%d failures\n", g_fails);
    return 1;
}
