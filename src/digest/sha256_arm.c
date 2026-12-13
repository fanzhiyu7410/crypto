/*
 * ARMv8 SHA-256（SHA2 扩展）。改编自 Jeffrey Walton 公共域 SHA-Intrinsics。
 * https://github.com/noloader/SHA-Intrinsics
 */
#include "digest/digest_internal.h"
#include "common/cpu.h"

#include <stdint.h>
#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>

int cl_sha256_arm_available(void)
{
    return (cl_cpu_features() & CL_CPU_ARM_SHA2) ? 1 : 0;
}

void cl_sha256_arm_blocks(uint32_t state[8], const uint8_t *data, size_t nblocks)
{
    static const uint32_t K[64] = {
        0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
        0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
        0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
        0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
        0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
        0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
        0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
        0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
        0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
        0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
        0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2
    };
    uint32x4_t STATE0, STATE1;
    size_t i;

    STATE0 = vld1q_u32(&state[0]);
    STATE1 = vld1q_u32(&state[4]);

    for (i = 0; i < nblocks; i++) {
        const uint8_t *blk = data + i * 64u;
        uint32x4_t MSG0, MSG1, MSG2, MSG3;
        uint32x4_t TMP0, TMP1, TMP2;
        uint32x4_t ABEF_SAVE = STATE0;
        uint32x4_t CDGH_SAVE = STATE1;

        MSG0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 0)));
        MSG1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 16)));
        MSG2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 32)));
        MSG3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blk + 48)));

#define SHA256_ROUND4(msg, kn)                                                 \
    do {                                                                       \
        TMP0 = vaddq_u32((msg), vld1q_u32(&(kn)));                             \
        TMP1 = vsha256hq_u32(STATE0, STATE1, TMP0);                            \
        TMP2 = vsha256h2q_u32(STATE1, STATE0, TMP0);                           \
        STATE0 = TMP1;                                                         \
        STATE1 = TMP2;                                                         \
    } while (0)
/* STATE0←hq、STATE1←h2（与 Walton/ARM 手册一致） */

        /* rounds 0..15 */
        SHA256_ROUND4(MSG0, K[0]);
        MSG0 = vsha256su0q_u32(MSG0, MSG1);
        SHA256_ROUND4(MSG1, K[4]);
        MSG0 = vsha256su1q_u32(MSG0, MSG2, MSG3);
        MSG1 = vsha256su0q_u32(MSG1, MSG2);
        SHA256_ROUND4(MSG2, K[8]);
        MSG1 = vsha256su1q_u32(MSG1, MSG3, MSG0);
        MSG2 = vsha256su0q_u32(MSG2, MSG3);
        SHA256_ROUND4(MSG3, K[12]);
        MSG2 = vsha256su1q_u32(MSG2, MSG0, MSG1);
        MSG3 = vsha256su0q_u32(MSG3, MSG0);

        /* rounds 16..31 */
        SHA256_ROUND4(MSG0, K[16]);
        MSG3 = vsha256su1q_u32(MSG3, MSG1, MSG2);
        MSG0 = vsha256su0q_u32(MSG0, MSG1);
        SHA256_ROUND4(MSG1, K[20]);
        MSG0 = vsha256su1q_u32(MSG0, MSG2, MSG3);
        MSG1 = vsha256su0q_u32(MSG1, MSG2);
        SHA256_ROUND4(MSG2, K[24]);
        MSG1 = vsha256su1q_u32(MSG1, MSG3, MSG0);
        MSG2 = vsha256su0q_u32(MSG2, MSG3);
        SHA256_ROUND4(MSG3, K[28]);
        MSG2 = vsha256su1q_u32(MSG2, MSG0, MSG1);
        MSG3 = vsha256su0q_u32(MSG3, MSG0);

        /* rounds 32..47 */
        SHA256_ROUND4(MSG0, K[32]);
        MSG3 = vsha256su1q_u32(MSG3, MSG1, MSG2);
        MSG0 = vsha256su0q_u32(MSG0, MSG1);
        SHA256_ROUND4(MSG1, K[36]);
        MSG0 = vsha256su1q_u32(MSG0, MSG2, MSG3);
        MSG1 = vsha256su0q_u32(MSG1, MSG2);
        SHA256_ROUND4(MSG2, K[40]);
        MSG1 = vsha256su1q_u32(MSG1, MSG3, MSG0);
        MSG2 = vsha256su0q_u32(MSG2, MSG3);
        SHA256_ROUND4(MSG3, K[44]);
        MSG2 = vsha256su1q_u32(MSG2, MSG0, MSG1);
        MSG3 = vsha256su0q_u32(MSG3, MSG0);

        /* rounds 48..63 */
        SHA256_ROUND4(MSG0, K[48]);
        MSG3 = vsha256su1q_u32(MSG3, MSG1, MSG2);
        SHA256_ROUND4(MSG1, K[52]);
        SHA256_ROUND4(MSG2, K[56]);
        SHA256_ROUND4(MSG3, K[60]);

#undef SHA256_ROUND4

        STATE0 = vaddq_u32(STATE0, ABEF_SAVE);
        STATE1 = vaddq_u32(STATE1, CDGH_SAVE);
    }

    vst1q_u32(&state[0], STATE0);
    vst1q_u32(&state[4], STATE1);
}

#else

int cl_sha256_arm_available(void)
{
    return 0;
}

void cl_sha256_arm_blocks(uint32_t state[8], const uint8_t *data, size_t nblocks)
{
    (void)state;
    (void)data;
    (void)nblocks;
}

#endif
