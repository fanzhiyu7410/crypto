#ifndef CRYPTOLIB_MONT_IFMA_REDUCE_H
#define CRYPTOLIB_MONT_IFMA_REDUCE_H

#include "bignum/mont_ifma.h"
#include "common/ct.h"

#include <stdint.h>

/*
 * radix-2^52 内核的收尾：进位归一，按需减一次 m。不对数据分支。
 *
 * almost=1 不做减法。各档宽度都满足 R' = 2^(52·n52) >= 2^8·m，所以只要输入
 * a, b < 2m，结果 (ab + um)/R' 就小于 2m，整条乘法链都不会越界。
 * almost=0 用掩码选择减去 m，输入 < 2m 时得到规范值。
 */
static inline void cl_ifma_reduce52(uint64_t *r, const uint64_t *t,
                                    const uint64_t *m, int n52, int almost)
{
    const uint64_t mask52 = 0x000FFFFFFFFFFFFFULL;
    uint64_t c[CL_IFMA_LIMBS_MAX], d[CL_IFMA_LIMBS_MAX];
    uint64_t carry = 0, borrow = 0, hi, keep;
    int i;

    if (almost) {
        for (i = 0; i < n52; i++) {
            const uint64_t v = t[i] + carry;

            r[i] = v & mask52;
            carry = v >> 52;
        }
        return;
    }
    for (i = 0; i < n52; i++) {
        const uint64_t v = t[i] + carry;
        uint64_t s;

        c[i] = v & mask52;
        carry = v >> 52;
        s = c[i] - m[i] - borrow;
        d[i] = s & mask52;
        borrow = s >> 63;
    }
    hi = t[n52] + carry;
    hi = (hi | ((uint64_t)0 - hi)) >> 63;
    keep = cl_ct_mask(borrow & (hi ^ 1u));
    for (i = 0; i < n52; i++)
        r[i] = d[i] ^ ((d[i] ^ c[i]) & keep);
}

#endif /* CRYPTOLIB_MONT_IFMA_REDUCE_H */
