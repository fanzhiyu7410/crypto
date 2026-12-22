/*
 * Keccak-f[1600]，ARMv8.2-SHA3 扩展：θ 用 EOR3/RAX1，θ 的异或与 ρ 旋转合成 XAR，
 * χ 用 BCAX，每轮约 76 条向量指令。单路，只用各寄存器的低 64 位。
 * 以 +sha3 编译，运行时由 cl_keccak_armv8_available() 决定是否调用。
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
     * 只在 Apple 核上启用：四条向量管线都能执行 SHA3 指令。Neoverse 等核只有
     * 一条管线支持，每轮 76 条就是 76 拍以上，慢于标量 C（N2 实测 C 为 544 MiB/s）。
     */
#if defined(__APPLE__)
    return (cl_cpu_features() & CL_CPU_ARM_SHA3) ? 1 : 0;
#else
    return 0;
#endif
}

#if defined(__clang__)
__attribute__((target("sha3")))
#endif
void cl_keccak_f1600_armv8(uint64_t s[25])
{
    uint64x2_t v0 = vcombine_u64(vld1_u64(s + 0), vdup_n_u64(0));
    uint64x2_t v1 = vcombine_u64(vld1_u64(s + 1), vdup_n_u64(0));
    uint64x2_t v2 = vcombine_u64(vld1_u64(s + 2), vdup_n_u64(0));
    uint64x2_t v3 = vcombine_u64(vld1_u64(s + 3), vdup_n_u64(0));
    uint64x2_t v4 = vcombine_u64(vld1_u64(s + 4), vdup_n_u64(0));
    uint64x2_t v5 = vcombine_u64(vld1_u64(s + 5), vdup_n_u64(0));
    uint64x2_t v6 = vcombine_u64(vld1_u64(s + 6), vdup_n_u64(0));
    uint64x2_t v7 = vcombine_u64(vld1_u64(s + 7), vdup_n_u64(0));
    uint64x2_t v8 = vcombine_u64(vld1_u64(s + 8), vdup_n_u64(0));
    uint64x2_t v9 = vcombine_u64(vld1_u64(s + 9), vdup_n_u64(0));
    uint64x2_t v10 = vcombine_u64(vld1_u64(s + 10), vdup_n_u64(0));
    uint64x2_t v11 = vcombine_u64(vld1_u64(s + 11), vdup_n_u64(0));
    uint64x2_t v12 = vcombine_u64(vld1_u64(s + 12), vdup_n_u64(0));
    uint64x2_t v13 = vcombine_u64(vld1_u64(s + 13), vdup_n_u64(0));
    uint64x2_t v14 = vcombine_u64(vld1_u64(s + 14), vdup_n_u64(0));
    uint64x2_t v15 = vcombine_u64(vld1_u64(s + 15), vdup_n_u64(0));
    uint64x2_t v16 = vcombine_u64(vld1_u64(s + 16), vdup_n_u64(0));
    uint64x2_t v17 = vcombine_u64(vld1_u64(s + 17), vdup_n_u64(0));
    uint64x2_t v18 = vcombine_u64(vld1_u64(s + 18), vdup_n_u64(0));
    uint64x2_t v19 = vcombine_u64(vld1_u64(s + 19), vdup_n_u64(0));
    uint64x2_t v20 = vcombine_u64(vld1_u64(s + 20), vdup_n_u64(0));
    uint64x2_t v21 = vcombine_u64(vld1_u64(s + 21), vdup_n_u64(0));
    uint64x2_t v22 = vcombine_u64(vld1_u64(s + 22), vdup_n_u64(0));
    uint64x2_t v23 = vcombine_u64(vld1_u64(s + 23), vdup_n_u64(0));
    uint64x2_t v24 = vcombine_u64(vld1_u64(s + 24), vdup_n_u64(0));
    int round;

    for (round = 0; round < 24; round++) {
        /* θ：列奇偶 */
        uint64x2_t c0 = veor3q_u64(veor3q_u64(v0, v5, v10), v15, v20);
        uint64x2_t c1 = veor3q_u64(veor3q_u64(v1, v6, v11), v16, v21);
        uint64x2_t c2 = veor3q_u64(veor3q_u64(v2, v7, v12), v17, v22);
        uint64x2_t c3 = veor3q_u64(veor3q_u64(v3, v8, v13), v18, v23);
        uint64x2_t c4 = veor3q_u64(veor3q_u64(v4, v9, v14), v19, v24);
        uint64x2_t d0 = vrax1q_u64(c4, c1);
        uint64x2_t d1 = vrax1q_u64(c0, c2);
        uint64x2_t d2 = vrax1q_u64(c1, c3);
        uint64x2_t d3 = vrax1q_u64(c2, c4);
        uint64x2_t d4 = vrax1q_u64(c3, c0);
        /* θ 异或 + ρ + π；XAR 是循环右移，故为 64 - 左移量 */
        uint64x2_t b0 = veorq_u64(v0, d0);
        uint64x2_t b1 = vxarq_u64(v6, d1, 20);
        uint64x2_t b2 = vxarq_u64(v12, d2, 21);
        uint64x2_t b3 = vxarq_u64(v18, d3, 43);
        uint64x2_t b4 = vxarq_u64(v24, d4, 50);
        uint64x2_t b5 = vxarq_u64(v3, d3, 36);
        uint64x2_t b6 = vxarq_u64(v9, d4, 44);
        uint64x2_t b7 = vxarq_u64(v10, d0, 61);
        uint64x2_t b8 = vxarq_u64(v16, d1, 19);
        uint64x2_t b9 = vxarq_u64(v22, d2, 3);
        uint64x2_t b10 = vxarq_u64(v1, d1, 63);
        uint64x2_t b11 = vxarq_u64(v7, d2, 58);
        uint64x2_t b12 = vxarq_u64(v13, d3, 39);
        uint64x2_t b13 = vxarq_u64(v19, d4, 56);
        uint64x2_t b14 = vxarq_u64(v20, d0, 46);
        uint64x2_t b15 = vxarq_u64(v4, d4, 37);
        uint64x2_t b16 = vxarq_u64(v5, d0, 28);
        uint64x2_t b17 = vxarq_u64(v11, d1, 54);
        uint64x2_t b18 = vxarq_u64(v17, d2, 49);
        uint64x2_t b19 = vxarq_u64(v23, d3, 8);
        uint64x2_t b20 = vxarq_u64(v2, d2, 2);
        uint64x2_t b21 = vxarq_u64(v8, d3, 9);
        uint64x2_t b22 = vxarq_u64(v14, d4, 25);
        uint64x2_t b23 = vxarq_u64(v15, d0, 23);
        uint64x2_t b24 = vxarq_u64(v21, d1, 62);

        /* χ：a ^ (c & ~b)；第 0 道并入 ι */
        v0 = veorq_u64(vbcaxq_u64(b0, b2, b1), vdupq_n_u64(RC[round]));
        v1 = vbcaxq_u64(b1, b3, b2);
        v2 = vbcaxq_u64(b2, b4, b3);
        v3 = vbcaxq_u64(b3, b0, b4);
        v4 = vbcaxq_u64(b4, b1, b0);
        v5 = vbcaxq_u64(b5, b7, b6);
        v6 = vbcaxq_u64(b6, b8, b7);
        v7 = vbcaxq_u64(b7, b9, b8);
        v8 = vbcaxq_u64(b8, b5, b9);
        v9 = vbcaxq_u64(b9, b6, b5);
        v10 = vbcaxq_u64(b10, b12, b11);
        v11 = vbcaxq_u64(b11, b13, b12);
        v12 = vbcaxq_u64(b12, b14, b13);
        v13 = vbcaxq_u64(b13, b10, b14);
        v14 = vbcaxq_u64(b14, b11, b10);
        v15 = vbcaxq_u64(b15, b17, b16);
        v16 = vbcaxq_u64(b16, b18, b17);
        v17 = vbcaxq_u64(b17, b19, b18);
        v18 = vbcaxq_u64(b18, b15, b19);
        v19 = vbcaxq_u64(b19, b16, b15);
        v20 = vbcaxq_u64(b20, b22, b21);
        v21 = vbcaxq_u64(b21, b23, b22);
        v22 = vbcaxq_u64(b22, b24, b23);
        v23 = vbcaxq_u64(b23, b20, b24);
        v24 = vbcaxq_u64(b24, b21, b20);
    }

    vst1q_lane_u64(s + 0, v0, 0);
    vst1q_lane_u64(s + 1, v1, 0);
    vst1q_lane_u64(s + 2, v2, 0);
    vst1q_lane_u64(s + 3, v3, 0);
    vst1q_lane_u64(s + 4, v4, 0);
    vst1q_lane_u64(s + 5, v5, 0);
    vst1q_lane_u64(s + 6, v6, 0);
    vst1q_lane_u64(s + 7, v7, 0);
    vst1q_lane_u64(s + 8, v8, 0);
    vst1q_lane_u64(s + 9, v9, 0);
    vst1q_lane_u64(s + 10, v10, 0);
    vst1q_lane_u64(s + 11, v11, 0);
    vst1q_lane_u64(s + 12, v12, 0);
    vst1q_lane_u64(s + 13, v13, 0);
    vst1q_lane_u64(s + 14, v14, 0);
    vst1q_lane_u64(s + 15, v15, 0);
    vst1q_lane_u64(s + 16, v16, 0);
    vst1q_lane_u64(s + 17, v17, 0);
    vst1q_lane_u64(s + 18, v18, 0);
    vst1q_lane_u64(s + 19, v19, 0);
    vst1q_lane_u64(s + 20, v20, 0);
    vst1q_lane_u64(s + 21, v21, 0);
    vst1q_lane_u64(s + 22, v22, 0);
    vst1q_lane_u64(s + 23, v23, 0);
    vst1q_lane_u64(s + 24, v24, 0);
}

#else

int cl_keccak_armv8_available(void) { return 0; }
void cl_keccak_f1600_armv8(uint64_t s[25]) { (void)s; }

#endif
