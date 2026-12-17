/*
 * Keccak-f[1600] using ARMv8.2-SHA3 extension (EOR3; explicit NEON
 * shift/rotate for rho and chi). Runtime-gated by CL_CPU_ARM_SHA3;
 * compiled with +sha3. One-way (lane0 of 128-bit regs);
 * falls back to C/AVX2 when unavailable.
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

int cl_keccak_armv8_available(void)
{
    /*
     * Apple Silicon（M1+）上 SHA3 ISA 路径实测慢于软实现（M4：~922 vs ~1030 MiB/s）。
     * 有 FEAT_SHA3 也优先走 soft；其它 aarch64 仍可启用 ISA。
     */
#if defined(__APPLE__)
    return 0;
#else
    return (cl_cpu_features() & CL_CPU_ARM_SHA3) ? 1 : 0;
#endif
}

/* ROL(x,1) == (x<<1)|(x>>63) */
static inline uint64x2_t keccak_rol1(uint64x2_t x)
{
    return vorrq_u64(vshlq_n_u64(x, 1), vshrq_n_u64(x, 63));
}

/* b_i ^ (~b_j1 & b_j2) */
static inline uint64x2_t keccak_chi(uint64x2_t b_i, uint64x2_t b_j1,
                                     uint64x2_t b_j2)
{
    uint64x2_t not_j1 = veorq_u64(b_j1, vdupq_n_u64(~(uint64_t)0));
    return veorq_u64(b_i, vandq_u64(b_j2, not_j1));
}

#if defined(__clang__)
__attribute__((target("sha3")))
#endif
void cl_keccak_f1600_armv8(uint64_t s[25])
{
    uint64x2_t v0 = vdupq_n_u64(s[0]);
    uint64x2_t v1 = vdupq_n_u64(s[1]);
    uint64x2_t v2 = vdupq_n_u64(s[2]);
    uint64x2_t v3 = vdupq_n_u64(s[3]);
    uint64x2_t v4 = vdupq_n_u64(s[4]);
    uint64x2_t v5 = vdupq_n_u64(s[5]);
    uint64x2_t v6 = vdupq_n_u64(s[6]);
    uint64x2_t v7 = vdupq_n_u64(s[7]);
    uint64x2_t v8 = vdupq_n_u64(s[8]);
    uint64x2_t v9 = vdupq_n_u64(s[9]);
    uint64x2_t v10 = vdupq_n_u64(s[10]);
    uint64x2_t v11 = vdupq_n_u64(s[11]);
    uint64x2_t v12 = vdupq_n_u64(s[12]);
    uint64x2_t v13 = vdupq_n_u64(s[13]);
    uint64x2_t v14 = vdupq_n_u64(s[14]);
    uint64x2_t v15 = vdupq_n_u64(s[15]);
    uint64x2_t v16 = vdupq_n_u64(s[16]);
    uint64x2_t v17 = vdupq_n_u64(s[17]);
    uint64x2_t v18 = vdupq_n_u64(s[18]);
    uint64x2_t v19 = vdupq_n_u64(s[19]);
    uint64x2_t v20 = vdupq_n_u64(s[20]);
    uint64x2_t v21 = vdupq_n_u64(s[21]);
    uint64x2_t v22 = vdupq_n_u64(s[22]);
    uint64x2_t v23 = vdupq_n_u64(s[23]);
    uint64x2_t v24 = vdupq_n_u64(s[24]);

    for (int round = 0; round < 24; round++) {
        /* Theta */
        uint64x2_t c0 = veor3q_u64(veor3q_u64(v0, v5, v10), v15, v20);
        uint64x2_t c1 = veor3q_u64(veor3q_u64(v1, v6, v11), v16, v21);
        uint64x2_t c2 = veor3q_u64(veor3q_u64(v2, v7, v12), v17, v22);
        uint64x2_t c3 = veor3q_u64(veor3q_u64(v3, v8, v13), v18, v23);
        uint64x2_t c4 = veor3q_u64(veor3q_u64(v4, v9, v14), v19, v24);
        uint64x2_t d0 = veorq_u64(c4, keccak_rol1(c1));
        uint64x2_t d1 = veorq_u64(c0, keccak_rol1(c2));
        uint64x2_t d2 = veorq_u64(c1, keccak_rol1(c3));
        uint64x2_t d3 = veorq_u64(c2, keccak_rol1(c4));
        uint64x2_t d4 = veorq_u64(c3, keccak_rol1(c0));
        v0 = veorq_u64(v0, d0);
        v1 = veorq_u64(v1, d1);
        v2 = veorq_u64(v2, d2);
        v3 = veorq_u64(v3, d3);
        v4 = veorq_u64(v4, d4);
        v5 = veorq_u64(v5, d0);
        v6 = veorq_u64(v6, d1);
        v7 = veorq_u64(v7, d2);
        v8 = veorq_u64(v8, d3);
        v9 = veorq_u64(v9, d4);
        v10 = veorq_u64(v10, d0);
        v11 = veorq_u64(v11, d1);
        v12 = veorq_u64(v12, d2);
        v13 = veorq_u64(v13, d3);
        v14 = veorq_u64(v14, d4);
        v15 = veorq_u64(v15, d0);
        v16 = veorq_u64(v16, d1);
        v17 = veorq_u64(v17, d2);
        v18 = veorq_u64(v18, d3);
        v19 = veorq_u64(v19, d4);
        v20 = veorq_u64(v20, d0);
        v21 = veorq_u64(v21, d1);
        v22 = veorq_u64(v22, d2);
        v23 = veorq_u64(v23, d3);
        v24 = veorq_u64(v24, d4);
        /* Rho + Pi */
        uint64x2_t b0 = v0;
        uint64x2_t b1 = vorrq_u64(vshlq_n_u64(v6, 44), vshrq_n_u64(v6, 20));
        uint64x2_t b2 = vorrq_u64(vshlq_n_u64(v12, 43), vshrq_n_u64(v12, 21));
        uint64x2_t b3 = vorrq_u64(vshlq_n_u64(v18, 21), vshrq_n_u64(v18, 43));
        uint64x2_t b4 = vorrq_u64(vshlq_n_u64(v24, 14), vshrq_n_u64(v24, 50));
        uint64x2_t b5 = vorrq_u64(vshlq_n_u64(v3, 28), vshrq_n_u64(v3, 36));
        uint64x2_t b6 = vorrq_u64(vshlq_n_u64(v9, 20), vshrq_n_u64(v9, 44));
        uint64x2_t b7 = vorrq_u64(vshlq_n_u64(v10, 3), vshrq_n_u64(v10, 61));
        uint64x2_t b8 = vorrq_u64(vshlq_n_u64(v16, 45), vshrq_n_u64(v16, 19));
        uint64x2_t b9 = vorrq_u64(vshlq_n_u64(v22, 61), vshrq_n_u64(v22, 3));
        uint64x2_t b10 = vorrq_u64(vshlq_n_u64(v1, 1), vshrq_n_u64(v1, 63));
        uint64x2_t b11 = vorrq_u64(vshlq_n_u64(v7, 6), vshrq_n_u64(v7, 58));
        uint64x2_t b12 = vorrq_u64(vshlq_n_u64(v13, 25), vshrq_n_u64(v13, 39));
        uint64x2_t b13 = vorrq_u64(vshlq_n_u64(v19, 8), vshrq_n_u64(v19, 56));
        uint64x2_t b14 = vorrq_u64(vshlq_n_u64(v20, 18), vshrq_n_u64(v20, 46));
        uint64x2_t b15 = vorrq_u64(vshlq_n_u64(v4, 27), vshrq_n_u64(v4, 37));
        uint64x2_t b16 = vorrq_u64(vshlq_n_u64(v5, 36), vshrq_n_u64(v5, 28));
        uint64x2_t b17 = vorrq_u64(vshlq_n_u64(v11, 10), vshrq_n_u64(v11, 54));
        uint64x2_t b18 = vorrq_u64(vshlq_n_u64(v17, 15), vshrq_n_u64(v17, 49));
        uint64x2_t b19 = vorrq_u64(vshlq_n_u64(v23, 56), vshrq_n_u64(v23, 8));
        uint64x2_t b20 = vorrq_u64(vshlq_n_u64(v2, 62), vshrq_n_u64(v2, 2));
        uint64x2_t b21 = vorrq_u64(vshlq_n_u64(v8, 55), vshrq_n_u64(v8, 9));
        uint64x2_t b22 = vorrq_u64(vshlq_n_u64(v14, 39), vshrq_n_u64(v14, 25));
        uint64x2_t b23 = vorrq_u64(vshlq_n_u64(v15, 41), vshrq_n_u64(v15, 23));
        uint64x2_t b24 = vorrq_u64(vshlq_n_u64(v21, 2), vshrq_n_u64(v21, 62));
        /* Chi */
        v0 = keccak_chi(b0, b1, b2);
        v1 = keccak_chi(b1, b2, b3);
        v2 = keccak_chi(b2, b3, b4);
        v3 = keccak_chi(b3, b4, b0);
        v4 = keccak_chi(b4, b0, b1);
        v5 = keccak_chi(b5, b6, b7);
        v6 = keccak_chi(b6, b7, b8);
        v7 = keccak_chi(b7, b8, b9);
        v8 = keccak_chi(b8, b9, b5);
        v9 = keccak_chi(b9, b5, b6);
        v10 = keccak_chi(b10, b11, b12);
        v11 = keccak_chi(b11, b12, b13);
        v12 = keccak_chi(b12, b13, b14);
        v13 = keccak_chi(b13, b14, b10);
        v14 = keccak_chi(b14, b10, b11);
        v15 = keccak_chi(b15, b16, b17);
        v16 = keccak_chi(b16, b17, b18);
        v17 = keccak_chi(b17, b18, b19);
        v18 = keccak_chi(b18, b19, b15);
        v19 = keccak_chi(b19, b15, b16);
        v20 = keccak_chi(b20, b21, b22);
        v21 = keccak_chi(b21, b22, b23);
        v22 = keccak_chi(b22, b23, b24);
        v23 = keccak_chi(b23, b24, b20);
        v24 = keccak_chi(b24, b20, b21);
        /* Iota */
        v0 = veorq_u64(v0, vdupq_n_u64(RC[round]));
    }
    s[0] = vgetq_lane_u64(v0, 0);
    s[1] = vgetq_lane_u64(v1, 0);
    s[2] = vgetq_lane_u64(v2, 0);
    s[3] = vgetq_lane_u64(v3, 0);
    s[4] = vgetq_lane_u64(v4, 0);
    s[5] = vgetq_lane_u64(v5, 0);
    s[6] = vgetq_lane_u64(v6, 0);
    s[7] = vgetq_lane_u64(v7, 0);
    s[8] = vgetq_lane_u64(v8, 0);
    s[9] = vgetq_lane_u64(v9, 0);
    s[10] = vgetq_lane_u64(v10, 0);
    s[11] = vgetq_lane_u64(v11, 0);
    s[12] = vgetq_lane_u64(v12, 0);
    s[13] = vgetq_lane_u64(v13, 0);
    s[14] = vgetq_lane_u64(v14, 0);
    s[15] = vgetq_lane_u64(v15, 0);
    s[16] = vgetq_lane_u64(v16, 0);
    s[17] = vgetq_lane_u64(v17, 0);
    s[18] = vgetq_lane_u64(v18, 0);
    s[19] = vgetq_lane_u64(v19, 0);
    s[20] = vgetq_lane_u64(v20, 0);
    s[21] = vgetq_lane_u64(v21, 0);
    s[22] = vgetq_lane_u64(v22, 0);
    s[23] = vgetq_lane_u64(v23, 0);
    s[24] = vgetq_lane_u64(v24, 0);
}

#else

int cl_keccak_armv8_available(void) { return 0; }
void cl_keccak_f1600_armv8(uint64_t s[25]) { (void)s; }

#endif
