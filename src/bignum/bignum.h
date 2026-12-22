#ifndef CRYPTOLIB_BIGNUM_H
#define CRYPTOLIB_BIGNUM_H

#include <stddef.h>
#include <stdint.h>

#include "cryptolib.h"

/*
 * 固定容量无符号大整数。
 *   - 小端 limb 顺序: limb[0] 最低位;
 *   - n 为有效 limb 数, 0 表示数值 0;
 *   - 容量按 4096 位模数留出余量, 供 RSA-4096 中间值使用。
 */
#define BN_LIMBS 160
#define BN_BITS (BN_LIMBS * 32)

typedef struct {
    uint32_t limb[BN_LIMBS];
    int n;
} Bn;

void bn_init(Bn *a);
void bn_set_u32(Bn *a, uint32_t v);
void bn_copy(Bn *r, const Bn *a);
int bn_is_zero(const Bn *a);
int bn_is_one(const Bn *a);
int bn_cmp(const Bn *a, const Bn *b);
int bn_bitlen(const Bn *a);
size_t bn_byte_len(const Bn *a);

/* 标量乘热循环：避免每次取位都跨翻译单元调用 */
static inline int bn_get_bit(const Bn *a, int bit)
{
    int limb;

    if (bit < 0)
        return 0;
    limb = bit / 32;
    if (limb >= a->n)
        return 0;
    return (int)((a->limb[limb] >> (bit & 31)) & 1u);
}

int bn_from_bytes(Bn *a, const uint8_t *buf, size_t len);
int bn_to_bytes(const Bn *a, uint8_t *buf, size_t len);

uint32_t bn_add(Bn *r, const Bn *a, const Bn *b);
uint32_t bn_sub(Bn *r, const Bn *a, const Bn *b);   /* 要求 a >= b */
int bn_mul(Bn *r, const Bn *a, const Bn *b);        /* 溢出返回 -1 */
int bn_mul_u32(Bn *r, const Bn *a, uint32_t v);     /* 溢出返回 -1 */
int bn_shl1(Bn *r, const Bn *a);                    /* 左移一位, 溢出返回 -1 */
void bn_shr1(Bn *r, const Bn *a);                   /* 右移一位 */
void bn_add_u32(Bn *r, const Bn *a, uint32_t v);
int bn_sub_u32(Bn *r, const Bn *a, uint32_t v);     /* 下溢返回 -1 */

uint32_t bn_mod_u32(const Bn *a, uint32_t m);
void bn_div_u32(Bn *q, uint32_t *rem, const Bn *a, uint32_t d);

/* r = a mod m, 二进制长除法; r 不能与 a 为同一对象 */
int bn_mod(Bn *r, const Bn *a, const Bn *m);

/* r = a^{-1} mod m, 奇模数的二进制扩展欧几里得; 不互素返回 -1 */
int bn_mod_inverse(Bn *r, const Bn *a, const Bn *m);

/* r = (a + b) mod m, 要求 a,b < m */
void bn_add_mod(Bn *r, const Bn *a, const Bn *b, const Bn *m);
/* r = (a - b) mod m, 要求 a,b < m */
void bn_sub_mod(Bn *r, const Bn *a, const Bn *b, const Bn *m);

/* 常数时间版本，用于私钥与 nonce。时间只与各操作数的肢数有关。 */
void bn_ct_normalize(Bn *a);
int bn_ct_lt(const Bn *a, const Bn *m);
/* a, b 必须已小于 m；r 可以与 a 或 b 相同 */
void bn_ct_add_mod(Bn *r, const Bn *a, const Bn *b, const Bn *m);
void bn_ct_sub_mod(Bn *r, const Bn *a, const Bn *b, const Bn *m);

int bn_ct_eq(const Bn *a, const Bn *b);
int bn_ct_mod(Bn *r, const Bn *a, const Bn *m); /* r 不能与 a 相同 */
/* r = a·b + c，按 na、nb 肢计算；c 不超过 nb 肢；放不下返回 -1 */
int bn_ct_mul_add(Bn *r, const Bn *a, int na, const Bn *b, int nb, const Bn *c);

/*
 * Montgomery 上下文。
 * 所有域元素以 Montgomery 形式 aR mod m 保存;
 * 加减可直接进行, 乘法用 mont_mul, 输入输出转换用 mont_to/mont_from。
 */
typedef struct {
    Bn mod;
    Bn rr;    /* R^2 mod m */
    Bn one;   /* R mod m */
    int n;
    uint32_t n0inv;   /* -m^{-1} mod 2^32 */
    uint64_t n0inv64; /* -m^{-1} mod 2^64（n==8 时 4×64 CIOS） */
    uint64_t mod_u64[64]; /* ≤4096 位模数的 uint64 肢缓存 */
    int mod_u64_n;        /* = n/2；0 表示未缓存 */
} Mont;

int mont_init(Mont *ctx, const Bn *m);   /* 模数必须为奇数且非 1 */
void mont_to(Bn *r, const Bn *a, const Mont *ctx);
void mont_from(Bn *r, const Bn *a, const Mont *ctx);
void mont_mul(Bn *r, const Bn *a, const Bn *b, const Mont *ctx);
void mont_sqr(Bn *r, const Bn *a, const Mont *ctx);
void mont_add(Bn *r, const Bn *a, const Bn *b, const Mont *ctx);
void mont_sub(Bn *r, const Bn *a, const Bn *b, const Mont *ctx);
void mont_set_one(Bn *r, const Mont *ctx);

/* r = base^exp mod m, 支持任意奇模数 */
int bn_mod_exp(Bn *r, const Bn *base, const Bn *exp, const Bn *m);

/* 使用已初始化的 Montgomery 上下文（避免每次 mont_init） */
int bn_mod_exp_mont(Bn *r, const Bn *base, const Bn *exp, const Mont *ctx);
/* 同上，但按模数整宽处理指数，不泄露指数位数；私钥指数必须用这个 */
int bn_mod_exp_mont_ct(Bn *r, const Bn *base, const Bn *exp, const Mont *ctx);

/*
 * CRT 双流：两条 1024 位模幂同步推进（radix 2^52 / IFMA 时更划算），
 * rp = bp^ep mod (ctxp 的模数)，rq = bq^eq mod (ctxq 的模数)。
 * 常数时间：只泄露肢数。两条上下文都必须同宽 mod_u64_n ∈ {8,16,24,32}（RSA CRT p/q）。
 */
int bn_mod_exp_mont_crt2(Bn *rp, Bn *rq, const Bn *bp, const Bn *bq,
                         const Bn *ep, const Bn *eq, const Mont *ctxp,
                         const Mont *ctxq);

/* 小公钥指数专用：e=65537 (=2^16+1) 仅 16 次平方 + 1 次乘 */
int bn_mod_exp_u32_mont(Bn *r, const Bn *base, uint32_t exp, const Mont *ctx);

/* 随机生成一个 [0, m) 内的数 */
int bn_random_below(Bn *r, const Bn *m);

/* Miller-Rabin 素性检测; rounds 建议 >= 16 */
int bn_is_prime(const Bn *n, int rounds, int *is_prime);

/* 生成指定位数的随机素数, 最高两位强制为 1 以保证乘积位宽 */
int bn_random_prime(Bn *p, int bits, int rounds);

#endif /* CRYPTOLIB_BIGNUM_H */
