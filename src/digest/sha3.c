#include "digest/digest_internal.h"
#include "common/common.h"
#include "common/cpu.h"
#include "common/mem.h"

#include <string.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

#if defined(__x86_64__) || defined(_M_X64)
#define CL_SHA3_AVX2 1
/* AVX2 单流 Keccak-f[1600]，入参为 XKCP mapState 置换布局 */
void cl_keccak_f1600_avx2(uint64_t p[25]);
#endif

/* χ：~a & b；开启 -mbmi2 时编译器常生成 ANDN */
#define CL_KECCAK_ANDN(x, y) (~(x) & (y))
/* aarch64：ROR/ROL 常降成本机 ror；置换主循环与 x64 软路径共用 */
#define CL_ROL64(x, n) cl_rotl64((x), (n))

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/*
 * XKCP AVX2 状态布局：mapState[k] 把标准 lane k 映射到内部槽位，
 * 即 p[mapState[k]] = s[k]，等价于 p[i] = s[inv[i]]。
 * CL_KECCAK_MAP 是 mapState，CL_KECCAK_INV 是其逆。
 */
static const uint8_t CL_KECCAK_MAP[25] = {
    0, 1, 2, 3, 4,
    7, 21, 10, 15, 20,
    5, 13, 22, 19, 12,
    8, 9, 18, 23, 16,
    6, 17, 14, 11, 24
};

static const uint8_t CL_KECCAK_INV[25] = {
    0, 1, 2, 3, 4,
    10, 20, 5, 15, 16,
    7, 23, 14, 11, 22,
    8, 19, 21, 17, 13,
    9, 6, 12, 18, 24
};

static int sha3_avx2_enabled(void)
{
#if defined(CL_SHA3_AVX2)
    return (cl_cpu_features() & CL_CPU_AVX2) != 0;
#else
    return 0;
#endif
}


/*
 * 一轮：θ → ρπ → χ → ι。状态在 25 个局部变量中，供 FastLoop 跨块复用。
 */
#define KECCAK_ROUND(A00, A01, A02, A03, A04, A05, A06, A07, A08, A09, A10,    \
                     A11, A12, A13, A14, A15, A16, A17, A18, A19, A20, A21,    \
                     A22, A23, A24, RC)                                       \
    do {                                                                       \
        uint64_t c0, c1, c2, c3, c4, d0, d1, d2, d3, d4;                       \
        uint64_t b00, b01, b02, b03, b04, b05, b06, b07, b08, b09;              \
        uint64_t b10, b11, b12, b13, b14, b15, b16, b17, b18, b19;              \
        uint64_t b20, b21, b22, b23, b24;                                       \
        c0 = (A00) ^ (A05) ^ (A10) ^ (A15) ^ (A20);                            \
        c1 = (A01) ^ (A06) ^ (A11) ^ (A16) ^ (A21);                            \
        c2 = (A02) ^ (A07) ^ (A12) ^ (A17) ^ (A22);                            \
        c3 = (A03) ^ (A08) ^ (A13) ^ (A18) ^ (A23);                            \
        c4 = (A04) ^ (A09) ^ (A14) ^ (A19) ^ (A24);                            \
        d0 = c4 ^ CL_ROL64(c1, 1);                                             \
        d1 = c0 ^ CL_ROL64(c2, 1);                                             \
        d2 = c1 ^ CL_ROL64(c3, 1);                                             \
        d3 = c2 ^ CL_ROL64(c4, 1);                                             \
        d4 = c3 ^ CL_ROL64(c0, 1);                                             \
        (A00) ^= d0;                                                           \
        (A05) ^= d0;                                                           \
        (A10) ^= d0;                                                           \
        (A15) ^= d0;                                                           \
        (A20) ^= d0;                                                           \
        (A01) ^= d1;                                                           \
        (A06) ^= d1;                                                           \
        (A11) ^= d1;                                                           \
        (A16) ^= d1;                                                           \
        (A21) ^= d1;                                                           \
        (A02) ^= d2;                                                           \
        (A07) ^= d2;                                                           \
        (A12) ^= d2;                                                           \
        (A17) ^= d2;                                                           \
        (A22) ^= d2;                                                           \
        (A03) ^= d3;                                                           \
        (A08) ^= d3;                                                           \
        (A13) ^= d3;                                                           \
        (A18) ^= d3;                                                           \
        (A23) ^= d3;                                                           \
        (A04) ^= d4;                                                           \
        (A09) ^= d4;                                                           \
        (A14) ^= d4;                                                           \
        (A19) ^= d4;                                                           \
        (A24) ^= d4;                                                           \
        b00 = (A00);                                                           \
        b01 = CL_ROL64((A06), 44);                                             \
        b02 = CL_ROL64((A12), 43);                                             \
        b03 = CL_ROL64((A18), 21);                                             \
        b04 = CL_ROL64((A24), 14);                                             \
        b05 = CL_ROL64((A03), 28);                                             \
        b06 = CL_ROL64((A09), 20);                                             \
        b07 = CL_ROL64((A10), 3);                                              \
        b08 = CL_ROL64((A16), 45);                                             \
        b09 = CL_ROL64((A22), 61);                                             \
        b10 = CL_ROL64((A01), 1);                                              \
        b11 = CL_ROL64((A07), 6);                                              \
        b12 = CL_ROL64((A13), 25);                                             \
        b13 = CL_ROL64((A19), 8);                                              \
        b14 = CL_ROL64((A20), 18);                                             \
        b15 = CL_ROL64((A04), 27);                                             \
        b16 = CL_ROL64((A05), 36);                                             \
        b17 = CL_ROL64((A11), 10);                                             \
        b18 = CL_ROL64((A17), 15);                                             \
        b19 = CL_ROL64((A23), 56);                                             \
        b20 = CL_ROL64((A02), 62);                                             \
        b21 = CL_ROL64((A08), 55);                                             \
        b22 = CL_ROL64((A14), 39);                                             \
        b23 = CL_ROL64((A15), 41);                                             \
        b24 = CL_ROL64((A21), 2);                                              \
        (A00) = b00 ^ CL_KECCAK_ANDN(b01, b02);                                \
        (A01) = b01 ^ CL_KECCAK_ANDN(b02, b03);                                \
        (A02) = b02 ^ CL_KECCAK_ANDN(b03, b04);                                \
        (A03) = b03 ^ CL_KECCAK_ANDN(b04, b00);                                \
        (A04) = b04 ^ CL_KECCAK_ANDN(b00, b01);                                \
        (A05) = b05 ^ CL_KECCAK_ANDN(b06, b07);                                \
        (A06) = b06 ^ CL_KECCAK_ANDN(b07, b08);                                \
        (A07) = b07 ^ CL_KECCAK_ANDN(b08, b09);                                \
        (A08) = b08 ^ CL_KECCAK_ANDN(b09, b05);                                \
        (A09) = b09 ^ CL_KECCAK_ANDN(b05, b06);                                \
        (A10) = b10 ^ CL_KECCAK_ANDN(b11, b12);                                \
        (A11) = b11 ^ CL_KECCAK_ANDN(b12, b13);                                \
        (A12) = b12 ^ CL_KECCAK_ANDN(b13, b14);                                \
        (A13) = b13 ^ CL_KECCAK_ANDN(b14, b10);                                \
        (A14) = b14 ^ CL_KECCAK_ANDN(b10, b11);                                \
        (A15) = b15 ^ CL_KECCAK_ANDN(b16, b17);                                \
        (A16) = b16 ^ CL_KECCAK_ANDN(b17, b18);                                \
        (A17) = b17 ^ CL_KECCAK_ANDN(b18, b19);                                \
        (A18) = b18 ^ CL_KECCAK_ANDN(b19, b15);                                \
        (A19) = b19 ^ CL_KECCAK_ANDN(b15, b16);                                \
        (A20) = b20 ^ CL_KECCAK_ANDN(b21, b22);                                \
        (A21) = b21 ^ CL_KECCAK_ANDN(b22, b23);                                \
        (A22) = b22 ^ CL_KECCAK_ANDN(b23, b24);                                \
        (A23) = b23 ^ CL_KECCAK_ANDN(b24, b20);                                \
        (A24) = b24 ^ CL_KECCAK_ANDN(b20, b21);                                \
        (A00) ^= (RC);                                                         \
    } while (0)

#define KECCAK_ROUNDS24(A00, A01, A02, A03, A04, A05, A06, A07, A08, A09, A10, \
                        A11, A12, A13, A14, A15, A16, A17, A18, A19, A20, A21, \
                        A22, A23, A24)                                         \
    do {                                                                       \
        int _kr;                                                               \
        for (_kr = 0; _kr < 24; _kr++) {                                       \
            KECCAK_ROUND(A00, A01, A02, A03, A04, A05, A06, A07, A08, A09, A10, \
                         A11, A12, A13, A14, A15, A16, A17, A18, A19, A20, A21, \
                         A22, A23, A24, KECCAK_RC[_kr]);                       \
        }                                                                      \
    } while (0)

static void keccak_f1600_soft(uint64_t s[25])
{
    uint64_t a00 = s[0], a01 = s[1], a02 = s[2], a03 = s[3], a04 = s[4];
    uint64_t a05 = s[5], a06 = s[6], a07 = s[7], a08 = s[8], a09 = s[9];
    uint64_t a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14];
    uint64_t a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18], a19 = s[19];
    uint64_t a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];

    KECCAK_ROUNDS24(a00, a01, a02, a03, a04, a05, a06, a07, a08, a09, a10, a11,
                    a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23,
                    a24);

    s[0] = a00;
    s[1] = a01;
    s[2] = a02;
    s[3] = a03;
    s[4] = a04;
    s[5] = a05;
    s[6] = a06;
    s[7] = a07;
    s[8] = a08;
    s[9] = a09;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
}

#if defined(CL_SHA3_AVX2)
static void keccak_to_avx2(uint64_t p[25], const uint64_t s[25])
{
    int i;
    for (i = 0; i < 25; i++)
        p[i] = s[CL_KECCAK_INV[i]];
}

static void keccak_from_avx2(uint64_t s[25], const uint64_t p[25])
{
    int i;
    for (i = 0; i < 25; i++)
        s[CL_KECCAK_INV[i]] = p[i];
}
#endif

static void keccak_f1600(uint64_t s[25])
{
#if defined(__aarch64__)
    if (!cl_cpu_soft_forced() && cl_keccak_armv8_available()) {
        cl_keccak_f1600_armv8(s);
        return;
    }
#endif
#if defined(CL_SHA3_AVX2)
    if (sha3_avx2_enabled()) {
        uint64_t p[25];
        keccak_to_avx2(p, s);
        cl_keccak_f1600_avx2(p);
        keccak_from_avx2(s, p);
        return;
    }
#endif
    keccak_f1600_soft(s);
}

CL_INLINE uint64_t keccak_load_lane(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
}

CL_INLINE void keccak_store_lane(uint8_t *p, uint64_t v)
{
    memcpy(p, &v, 8);
}

CL_INLINE void keccak_xor_byte(uint64_t s[25], size_t pos, uint8_t v)
{
    s[pos / 8] ^= (uint64_t)v << (8 * (pos % 8));
}

#if defined(__aarch64__)
/* rate 对齐时整块 lane 异或；SHA3-256 等 136 字节 rate 走 8 对 uint64x2 */
static void keccak_xor_lanes_a64(uint64_t s[25], size_t lane_off,
                                 const uint8_t *data, unsigned lanes)
{
    unsigned i = 0;

    for (; i + 2u <= lanes; i += 2) {
        size_t li = lane_off + (size_t)i;
        uint64x2_t st = vld1q_u64(s + li);
        uint64x2_t dt = vld1q_u64((const uint64_t *)(const void *)(data + i * 8));

        vst1q_u64(s + li, veorq_u64(st, dt));
    }
    for (; i < lanes; i++)
        s[lane_off + i] ^= keccak_load_lane(data + i * 8);
}
#endif

CL_INLINE void keccak_xor_bytes(uint64_t s[25], size_t pos, const uint8_t *data,
                                size_t len)
{
    size_t i;

#if defined(__aarch64__)
    if ((pos & 7u) == 0 && len >= 16) {
        unsigned lanes = (unsigned)(len / 8u);
        size_t tail = len & 7u;

        keccak_xor_lanes_a64(s, pos / 8u, data, lanes);
        if (tail == 0)
            return;
        pos += (size_t)lanes * 8u;
        data += (size_t)lanes * 8u;
        len = tail;
    }
#endif
    for (i = 0; i < len; i++)
        keccak_xor_byte(s, pos + i, data[i]);
}

/* 状态留在寄存器：连续整块吸收 + 置换，末尾写回 */
static size_t keccak_fastloop_soft(uint64_t s[25], const uint8_t *data,
                                   size_t len, size_t rate)
{
    uint64_t a00 = s[0], a01 = s[1], a02 = s[2], a03 = s[3], a04 = s[4];
    uint64_t a05 = s[5], a06 = s[6], a07 = s[7], a08 = s[8], a09 = s[9];
    uint64_t a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14];
    uint64_t a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18], a19 = s[19];
    uint64_t a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];
    size_t done = 0;
    unsigned lanes = (unsigned)(rate / 8u);

    while (len >= rate) {
#if defined(__aarch64__)
        if (lanes == 17u) {
            /* SHA3-256：136 字节 rate，uint64x2 成对取数异或 */
            const uint64_t *kd = (const uint64_t *)(const void *)data;
            uint64x2_t k;

            k = vld1q_u64(kd + 0);
            a00 ^= vgetq_lane_u64(k, 0);
            a01 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 2);
            a02 ^= vgetq_lane_u64(k, 0);
            a03 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 4);
            a04 ^= vgetq_lane_u64(k, 0);
            a05 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 6);
            a06 ^= vgetq_lane_u64(k, 0);
            a07 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 8);
            a08 ^= vgetq_lane_u64(k, 0);
            a09 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 10);
            a10 ^= vgetq_lane_u64(k, 0);
            a11 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 12);
            a12 ^= vgetq_lane_u64(k, 0);
            a13 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 14);
            a14 ^= vgetq_lane_u64(k, 0);
            a15 ^= vgetq_lane_u64(k, 1);
            k = vld1q_u64(kd + 16);
            a16 ^= vgetq_lane_u64(k, 0);
        } else
#endif
        {
        a00 ^= keccak_load_lane(data + 0);
        a01 ^= keccak_load_lane(data + 8);
        a02 ^= keccak_load_lane(data + 16);
        a03 ^= keccak_load_lane(data + 24);
        a04 ^= keccak_load_lane(data + 32);
        a05 ^= keccak_load_lane(data + 40);
        a06 ^= keccak_load_lane(data + 48);
        a07 ^= keccak_load_lane(data + 56);
        a08 ^= keccak_load_lane(data + 64);
        if (lanes > 9u) {
            a09 ^= keccak_load_lane(data + 72);
            a10 ^= keccak_load_lane(data + 80);
            a11 ^= keccak_load_lane(data + 88);
            a12 ^= keccak_load_lane(data + 96);
            if (lanes > 13u) {
                a13 ^= keccak_load_lane(data + 104);
                a14 ^= keccak_load_lane(data + 112);
                a15 ^= keccak_load_lane(data + 120);
                a16 ^= keccak_load_lane(data + 128);
                if (lanes > 17u)
                    a17 ^= keccak_load_lane(data + 136);
            }
        }
        }
        KECCAK_ROUNDS24(a00, a01, a02, a03, a04, a05, a06, a07, a08, a09, a10,
                        a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21,
                        a22, a23, a24);
        data += rate;
        len -= rate;
        done += rate;
    }

    s[0] = a00;
    s[1] = a01;
    s[2] = a02;
    s[3] = a03;
    s[4] = a04;
    s[5] = a05;
    s[6] = a06;
    s[7] = a07;
    s[8] = a08;
    s[9] = a09;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
    return done;
}

#if defined(CL_SHA3_AVX2)
/* 整块吸收走 AVX2 置换：状态保持置换布局，块间只做 lane 索引异或 */
static size_t keccak_fastloop_avx2(uint64_t s[25], const uint8_t *data,
                                   size_t len, size_t rate)
{
    uint64_t p[25];
    size_t done = 0;
    unsigned lanes = (unsigned)(rate / 8u);
    unsigned i;

    keccak_to_avx2(p, s);
    while (len >= rate) {
        for (i = 0; i < lanes; i++)
            p[CL_KECCAK_MAP[i]] ^= keccak_load_lane(data + 8u * i);
        cl_keccak_f1600_avx2(p);
        data += rate;
        len -= rate;
        done += rate;
    }
    keccak_from_avx2(s, p);
    return done;
}
#endif

#if defined(__aarch64__)
static size_t keccak_fastloop_armv8(uint64_t s[25], const uint8_t *data, size_t len,
                                    size_t rate)
{
    size_t done = 0;
    unsigned lanes = (unsigned)(rate / 8u);

    while (len >= rate) {
        keccak_xor_lanes_a64(s, 0, data, lanes);
        cl_keccak_f1600_armv8(s);
        data += rate;
        len -= rate;
        done += rate;
    }
    return done;
}
#endif

static size_t keccak_fastloop(uint64_t s[25], const uint8_t *data, size_t len,
                              size_t rate)
{
#if defined(__aarch64__)
    if (!cl_cpu_soft_forced() && cl_keccak_armv8_available())
        return keccak_fastloop_armv8(s, data, len, rate);
#endif
#if defined(CL_SHA3_AVX2)
    if (sha3_avx2_enabled())
        return keccak_fastloop_avx2(s, data, len, rate);
#endif
    return keccak_fastloop_soft(s, data, len, rate);
}

static void sha3_init(DigestCtx *ctx)
{
    memset(ctx->u.keccak.s, 0, sizeof(ctx->u.keccak.s));
    ctx->u.keccak.total = 0;
    ctx->u.keccak.pos = 0;
}

void sha3_224_init(DigestCtx *ctx) { sha3_init(ctx); }
void sha3_256_init(DigestCtx *ctx) { sha3_init(ctx); }
void sha3_384_init(DigestCtx *ctx) { sha3_init(ctx); }
void sha3_512_init(DigestCtx *ctx) { sha3_init(ctx); }

void sha3_update(DigestCtx *ctx, const uint8_t *data, size_t len)
{
    size_t rate = ctx->spec->block_size;
    size_t pos = ctx->u.keccak.pos;
    uint64_t *s = ctx->u.keccak.s;

    if (len == 0)
        return;

    ctx->u.keccak.total += (uint64_t)len;

    if (pos > 0) {
        size_t take = rate - pos;
        if (take > len)
            take = len;
        keccak_xor_bytes(s, pos, data, take);
        pos += take;
        data += take;
        len -= take;
        if (pos == rate) {
            keccak_f1600(s);
            pos = 0;
        }
    }

    if (len >= rate) {
        size_t n = keccak_fastloop(s, data, len, rate);
        data += n;
        len -= n;
    }

    if (len > 0)
        keccak_xor_bytes(s, 0, data, len);
    ctx->u.keccak.pos = pos + len;
}

void sha3_final(DigestCtx *ctx, uint8_t *out)
{
    size_t rate = ctx->spec->block_size;
    size_t out_len = ctx->spec->digest_size;
    size_t pos = ctx->u.keccak.pos;
    size_t i;
    uint64_t *s = ctx->u.keccak.s;

    keccak_xor_byte(s, pos, 0x06);
    keccak_xor_byte(s, rate - 1, 0x80);
    keccak_f1600(s);

    for (i = 0; i + 8u <= out_len; i += 8u)
        keccak_store_lane(out + i, s[i / 8u]);
    for (; i < out_len; i++)
        out[i] = (uint8_t)(s[i / 8u] >> (8 * (i % 8u)));

    cl_secure_zero(ctx, sizeof(*ctx));
}
