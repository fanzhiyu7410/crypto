/*
 * P-256 固定基：OpenSSL booth-w7 + 硬编码表 + point_add_affine（Apache-2.0 思路）。
 * 仅 aarch64 + CRYPTOLIB_FE256_NISTZ_ASM。
 */
#include "ecc/fe256_nistz.h"

#if FE256_NISTZ

#include "ecc/fe256.h"
#include "bignum/bignum.h"

#include <string.h>

/* Mont(1) = R mod p */
static const uint64_t NISTZ_ONE[4] = {
    0x0000000000000001ULL, 0xffffffff00000000ULL,
    0xffffffffffffffffULL, 0x00000000fffffffeULL
};

static unsigned booth_recode_w7(unsigned in)
{
    unsigned s, d;

    s = ~((in >> 7) - 1u);
    d = (1u << 8) - in - 1u;
    d = (d & s) | (in & ~s);
    d = (d >> 1) + (d & 1u);
    return (d << 1) + (s & 1u);
}

static void copy_conditional(uint64_t dst[4], const uint64_t src[4],
                             uint64_t move)
{
    uint64_t mask1 = 0u - move;
    uint64_t mask2 = ~mask1;

    dst[0] = (src[0] & mask1) ^ (dst[0] & mask2);
    dst[1] = (src[1] & mask1) ^ (dst[1] & mask2);
    dst[2] = (src[2] & mask1) ^ (dst[2] & mask2);
    dst[3] = (src[3] & mask1) ^ (dst[3] & mask2);
}

static uint64_t is_zero(uint64_t in)
{
    in = ~in & (in - 1u);
    return in >> 63;
}

/*
 * out = k·G（Jacobian，Montgomery 域）。
 * k 为小端 Bn，已 < n 或本函数内约到阶上由调用方保证 bitlen≤256。
 */
int fe256_nistz_scalarmult_base(uint64_t out_x[4], uint64_t out_y[4],
                                uint64_t out_z[4], const uint32_t *k_limbs,
                                int k_n)
{
    unsigned char p_str[33];
    unsigned idx = 0;
    const unsigned window_size = 7;
    const unsigned mask = (1u << (window_size + 1)) - 1u;
    unsigned wvalue;
    union {
        ClNistzPoint p;
        ClNistzAffine a;
    } t, p;
    uint64_t infty;
    int i;

    memset(p_str, 0, sizeof(p_str));
    for (i = 0; i < k_n && i < 8; i++) {
        uint32_t d = k_limbs[i];
        int off = i * 4;

        p_str[off + 0] = (unsigned char)d;
        p_str[off + 1] = (unsigned char)(d >> 8);
        p_str[off + 2] = (unsigned char)(d >> 16);
        p_str[off + 3] = (unsigned char)(d >> 24);
    }

    /* First window */
    wvalue = ((unsigned)p_str[0] << 1) & mask;
    idx += window_size;
    wvalue = booth_recode_w7(wvalue);
    cl_ecp_nistz256_gather_w7(&p.a, cl_ecp_nistz256_precomputed[0],
                              (int)(wvalue >> 1)); /* row decays to Affine* */
    cl_ecp_nistz256_neg(p.p.Z, p.p.Y);
    copy_conditional(p.p.Y, p.p.Z, wvalue & 1u);

    infty = p.p.X[0] | p.p.X[1] | p.p.X[2] | p.p.X[3] | p.p.Y[0] | p.p.Y[1] |
            p.p.Y[2] | p.p.Y[3];
    infty = 0u - is_zero(infty);
    infty = ~infty;
    p.p.Z[0] = NISTZ_ONE[0] & infty;
    p.p.Z[1] = NISTZ_ONE[1] & infty;
    p.p.Z[2] = NISTZ_ONE[2] & infty;
    p.p.Z[3] = NISTZ_ONE[3] & infty;

    for (i = 1; i < 37; i++) {
        unsigned off = (idx - 1) / 8;

        wvalue = (unsigned)p_str[off] | ((unsigned)p_str[off + 1] << 8);
        wvalue = (wvalue >> ((idx - 1) % 8)) & mask;
        idx += window_size;
        wvalue = booth_recode_w7(wvalue);
        cl_ecp_nistz256_gather_w7(&t.a, cl_ecp_nistz256_precomputed[i],
                                  (int)(wvalue >> 1));
        cl_ecp_nistz256_neg(t.p.Z, t.a.Y);
        copy_conditional(t.a.Y, t.p.Z, wvalue & 1u);
        cl_ecp_nistz256_point_add_affine(&p.p, &p.p, &t.a);
    }

    memcpy(out_x, p.p.X, 32);
    memcpy(out_y, p.p.Y, 32);
    memcpy(out_z, p.p.Z, 32);
    return 0;
}

#endif /* FE256_NISTZ */
