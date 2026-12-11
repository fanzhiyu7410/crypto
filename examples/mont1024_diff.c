/*
 * 差分：cl_mont_mul1024_adx vs C CIOS（cl_mont_mul_u64）。
 */
#include "bignum/mont_adx.h"

#include <stdio.h>
#include <string.h>

static uint64_t splitmix64(uint64_t *s)
{
    uint64_t z = (*s += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

int main(void)
{
    uint64_t a[16], b[16], m[16], rc[16], ra[16];
    uint64_t n0, rng = 0xC0FFEEULL;
    int t, i, almost, fails = 0;
    const int N = 4096;

    if (!cl_mont_mul1024_adx_available()) {
        printf("ADX unavailable — skip\n");
        return 0;
    }

    for (t = 0; t < N; t++) {
        for (i = 0; i < 16; i++) {
            a[i] = splitmix64(&rng);
            b[i] = splitmix64(&rng);
            m[i] = splitmix64(&rng);
        }
        m[0] |= 1ULL;
        n0 = cl_mont_n0_u64(m[0]);

        for (almost = 0; almost <= 1; almost++) {
            memset(rc, 0, sizeof(rc));
            memset(ra, 0, sizeof(ra));
            cl_mont_mul_u64(rc, a, b, m, 16, n0, almost);
            cl_mont_mul1024_adx(ra, a, b, m, n0, almost);

            if (memcmp(rc, ra, sizeof(rc)) != 0) {
                fails++;
                printf("FAIL trial %d almost=%d n0=%016llx\n", t, almost,
                       (unsigned long long)n0);
                for (i = 0; i < 16; i++) {
                    if (rc[i] != ra[i])
                        printf("  [%2d] C=%016llx ASM=%016llx\n", i,
                               (unsigned long long)rc[i],
                               (unsigned long long)ra[i]);
                }
                if (fails >= 3)
                    break;
            }
        }
        if (fails >= 3)
            break;
    }

    if (fails == 0) {
        printf("OK %d trials x almost=0/1 ASM≡C\n", N);
        return 0;
    }
    printf("%d failures\n", fails);
    return 1;
}
