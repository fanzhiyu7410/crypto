#include "bignum/bignum.h"
#include "bignum/mont_ifma.h"
#include "common/common.h"
#include "common/mem.h"
#include "common/random.h"

#include <string.h>

static void bn_trim(Bn *a)
{
    while (a->n > 0 && a->limb[a->n - 1] == 0)
        a->n--;
}

void bn_init(Bn *a)
{
    memset(a->limb, 0, sizeof(a->limb));
    a->n = 0;
}

void bn_set_u32(Bn *a, uint32_t v)
{
    bn_init(a);
    if (v != 0) {
        a->limb[0] = v;
        a->n = 1;
    }
}

void bn_copy(Bn *r, const Bn *a)
{
    if (r == a)
        return;
    memcpy(r->limb, a->limb, sizeof(uint32_t) * (size_t)a->n);
    if (a->n < BN_LIMBS)
        memset(r->limb + a->n, 0, sizeof(uint32_t) * (BN_LIMBS - (size_t)a->n));
    r->n = a->n;
}

int bn_is_zero(const Bn *a)
{
    return a->n == 0;
}

int bn_is_one(const Bn *a)
{
    return a->n == 1 && a->limb[0] == 1;
}

int bn_cmp(const Bn *a, const Bn *b)
{
    int i;

    if (a->n != b->n)
        return a->n < b->n ? -1 : 1;
    for (i = a->n - 1; i >= 0; i--) {
        if (a->limb[i] != b->limb[i])
            return a->limb[i] < b->limb[i] ? -1 : 1;
    }
    return 0;
}

int bn_bitlen(const Bn *a)
{
    uint32_t top;
    int bits = 0;

    if (a->n == 0)
        return 0;
    top = a->limb[a->n - 1];
    while (top != 0) {
        bits++;
        top >>= 1;
    }
    return (a->n - 1) * 32 + bits;
}

size_t bn_byte_len(const Bn *a)
{
    int bits = bn_bitlen(a);
    return (size_t)((bits + 7) / 8);
}

int bn_from_bytes(Bn *a, const uint8_t *buf, size_t len)
{
    size_t i;

    if (len > (size_t)BN_LIMBS * 4)
        return -1;

    bn_init(a);
    for (i = 0; i < len; i++) {
        size_t pos = len - 1 - i;
        uint32_t v = buf[pos];
        int limb = (int)(i / 4);
        int shift = (int)(i % 4) * 8;
        a->limb[limb] |= v << shift;
    }
    a->n = (int)((len + 3) / 4);
    bn_trim(a);
    return 0;
}

int bn_to_bytes(const Bn *a, uint8_t *buf, size_t len)
{
    size_t need = bn_byte_len(a);

    if (need > len)
        return -1;
    memset(buf, 0, len);
    {
        size_t i;
        for (i = 0; i < need; i++) {
            size_t pos = len - 1 - i;
            int limb = (int)(i / 4);
            int shift = (int)(i % 4) * 8;
            buf[pos] = (uint8_t)(a->limb[limb] >> shift);
        }
    }
    return 0;
}

uint32_t bn_add(Bn *r, const Bn *a, const Bn *b)
{
    uint32_t out[BN_LIMBS + 1];
    int n = CL_MAX(a->n, b->n);
    uint64_t carry = 0;
    int i;

    if (n == 0) {
        bn_init(r);
        return 0;
    }

    for (i = 0; i < n; i++) {
        uint64_t s = carry;
        if (i < a->n)
            s += a->limb[i];
        if (i < b->n)
            s += b->limb[i];
        out[i] = (uint32_t)s;
        carry = s >> 32;
    }

    /*
     * 返回值表示"结果无法装入 BN_LIMBS"。
     * 若仍有空间, 把进位写入新 limb, 并返回 0 (不是溢出)。
     * 旧实现把已写入的高位 limb 再当作溢出进位返回, 导致 bn_add_mod 误减。
     */
    if (carry != 0) {
        if (n >= BN_LIMBS) {
            memcpy(r->limb, out, sizeof(uint32_t) * (size_t)BN_LIMBS);
            r->n = BN_LIMBS;
            bn_trim(r);
            return 1;
        }
        out[n] = (uint32_t)carry;
        memcpy(r->limb, out, sizeof(uint32_t) * (size_t)(n + 1));
        if (n + 1 < BN_LIMBS)
            memset(r->limb + n + 1, 0,
                   sizeof(uint32_t) * (BN_LIMBS - (size_t)(n + 1)));
        r->n = n + 1;
        bn_trim(r);
        return 0;
    }

    memcpy(r->limb, out, sizeof(uint32_t) * (size_t)n);
    if (n < BN_LIMBS)
        memset(r->limb + n, 0,
               sizeof(uint32_t) * (BN_LIMBS - (size_t)n));
    r->n = n;
    bn_trim(r);
    return 0;
}

uint32_t bn_sub(Bn *r, const Bn *a, const Bn *b)
{
    uint32_t out[BN_LIMBS];
    uint64_t borrow = 0;
    int i;

    for (i = 0; i < a->n; i++) {
        uint64_t av = a->limb[i];
        uint64_t bv = (i < b->n) ? b->limb[i] : 0;
        uint64_t v = av - bv - borrow;
        out[i] = (uint32_t)v;
        borrow = (v >> 32) & 1u;
    }

    memcpy(r->limb, out, sizeof(uint32_t) * (size_t)a->n);
    if (a->n < BN_LIMBS)
        memset(r->limb + a->n, 0,
               sizeof(uint32_t) * (BN_LIMBS - (size_t)a->n));
    r->n = a->n;
    bn_trim(r);
    return (uint32_t)borrow;
}

void bn_add_u32(Bn *r, const Bn *a, uint32_t v)
{
    uint64_t carry = v;
    int i;

    for (i = 0; i < a->n && carry != 0; i++) {
        uint64_t s = (uint64_t)a->limb[i] + carry;
        r->limb[i] = (uint32_t)s;
        carry = s >> 32;
    }
    if (r != a) {
        for (; i < a->n; i++)
            r->limb[i] = a->limb[i];
        if (a->n < BN_LIMBS)
            memset(r->limb + a->n, 0,
                   sizeof(uint32_t) * (BN_LIMBS - (size_t)a->n));
        r->n = a->n;
    }
    if (carry != 0 && r->n < BN_LIMBS)
        r->limb[r->n++] = (uint32_t)carry;
    bn_trim(r);
}

int bn_sub_u32(Bn *r, const Bn *a, uint32_t v)
{
    uint64_t borrow = v;
    int i;

    for (i = 0; i < a->n && borrow != 0; i++) {
        uint64_t s = (uint64_t)a->limb[i] - borrow;
        r->limb[i] = (uint32_t)s;
        borrow = (s >> 32) & 1u;
    }
    if (r != a) {
        for (; i < a->n; i++)
            r->limb[i] = a->limb[i];
        if (a->n < BN_LIMBS)
            memset(r->limb + a->n, 0,
                   sizeof(uint32_t) * (BN_LIMBS - (size_t)a->n));
        r->n = a->n;
    }
    bn_trim(r);
    return borrow != 0 ? -1 : 0;
}

int bn_mul(Bn *r, const Bn *a, const Bn *b)
{
    uint32_t out[2 * BN_LIMBS];
    int i, j;

    if (a->n == 0 || b->n == 0) {
        bn_init(r);
        return 0;
    }
    if (a->n + b->n > BN_LIMBS)
        return -1;

    memset(out, 0, sizeof(out));
    for (i = 0; i < a->n; i++) {
        uint64_t carry = 0;
        for (j = 0; j < b->n; j++) {
            uint64_t cur = (uint64_t)out[i + j] +
                           (uint64_t)a->limb[i] * b->limb[j] + carry;
            out[i + j] = (uint32_t)cur;
            carry = cur >> 32;
        }
        out[i + b->n] = (uint32_t)carry;
    }

    memcpy(r->limb, out, sizeof(uint32_t) * (size_t)(a->n + b->n));
    if (a->n + b->n < BN_LIMBS)
        memset(r->limb + a->n + b->n, 0,
               sizeof(uint32_t) * (BN_LIMBS - (size_t)(a->n + b->n)));
    r->n = a->n + b->n;
    bn_trim(r);
    return 0;
}

int bn_mul_u32(Bn *r, const Bn *a, uint32_t v)
{
    uint64_t carry = 0;
    int n = a->n;
    int i;

    if (v == 0 || n == 0) {
        bn_init(r);
        return 0;
    }
    if (v == 1) {
        bn_copy(r, a);
        return 0;
    }
    if (n >= BN_LIMBS)
        return -1;

    for (i = 0; i < n; i++) {
        uint64_t cur = (uint64_t)a->limb[i] * v + carry;
        r->limb[i] = (uint32_t)cur;
        carry = cur >> 32;
    }
    r->limb[n] = (uint32_t)carry;
    r->n = n + 1;
    if (r->n < BN_LIMBS)
        memset(r->limb + r->n, 0,
               sizeof(uint32_t) * (BN_LIMBS - (size_t)r->n));
    bn_trim(r);
    return 0;
}

int bn_shl1(Bn *r, const Bn *a)
{
    uint32_t carry = 0;
    int n = a->n;
    int i;

    if (n == 0) {
        bn_init(r);
        return 0;
    }
    if (n >= BN_LIMBS && (a->limb[n - 1] >> 31) != 0)
        return -1;

    for (i = 0; i < n; i++) {
        uint32_t v = a->limb[i];
        r->limb[i] = (v << 1) | carry;
        carry = v >> 31;
    }
    if (carry != 0) {
        if (n >= BN_LIMBS)
            return -1;
        r->limb[n] = carry;
        r->n = n + 1;
    } else {
        r->n = n;
    }
    if (r->n < BN_LIMBS)
        memset(r->limb + r->n, 0,
               sizeof(uint32_t) * (BN_LIMBS - (size_t)r->n));
    bn_trim(r);
    return 0;
}

void bn_shr1(Bn *r, const Bn *a)
{
    uint32_t carry = 0;
    int n = a->n;
    int i;

    for (i = n - 1; i >= 0; i--) {
        uint32_t v = a->limb[i];
        r->limb[i] = (v >> 1) | (carry << 31);
        carry = v & 1u;
    }
    r->n = n;
    if (n < BN_LIMBS)
        memset(r->limb + n, 0,
               sizeof(uint32_t) * (BN_LIMBS - (size_t)n));
    bn_trim(r);
}

uint32_t bn_mod_u32(const Bn *a, uint32_t m)
{    uint64_t rem = 0;
    int i;

    if (m == 0)
        return 0;
    for (i = a->n - 1; i >= 0; i--) {
        rem = ((rem << 32) | a->limb[i]) % m;
    }
    return (uint32_t)rem;
}

void bn_div_u32(Bn *q, uint32_t *rem, const Bn *a, uint32_t d)
{
    uint64_t r = 0;
    int i;

    if (q != NULL) {
        q->n = a->n;
        memset(q->limb, 0, sizeof(q->limb));
    }
    if (d == 0) {
        if (rem != NULL)
            *rem = 0;
        return;
    }

    for (i = a->n - 1; i >= 0; i--) {
        uint64_t cur = (r << 32) | a->limb[i];
        uint32_t digit = (uint32_t)(cur / d);
        r = cur % d;
        if (q != NULL)
            q->limb[i] = digit;
    }
    if (q != NULL)
        bn_trim(q);
    if (rem != NULL)
        *rem = (uint32_t)r;
}

static int bn_lshift_bits(Bn *r, const Bn *a, int bits)
{
    int words;
    int rem;
    int i;
    uint32_t carry;

    if (bits < 0)
        return -1;
    if (bits == 0) {
        bn_copy(r, a);
        return 0;
    }
    if (bn_is_zero(a)) {
        bn_init(r);
        return 0;
    }

    words = bits / 32;
    rem = bits % 32;
    if (a->n + words + (rem ? 1 : 0) > BN_LIMBS)
        return -1;

    bn_init(r);
    for (i = 0; i < a->n; i++)
        r->limb[i + words] = a->limb[i];
    r->n = a->n + words;

    if (rem) {
        carry = 0;
        for (i = words; i < r->n; i++) {
            uint32_t v = r->limb[i];
            r->limb[i] = (v << rem) | carry;
            carry = v >> (32 - rem);
        }
        if (carry) {
            if (r->n >= BN_LIMBS)
                return -1;
            r->limb[r->n++] = carry;
        }
    }
    bn_trim(r);
    return 0;
}

int bn_mod(Bn *r, const Bn *a, const Bn *m)
{
    int i;

    if (bn_is_zero(m) || r == a)
        return -1;
    if (bn_cmp(a, m) < 0) {
        bn_copy(r, a);
        return 0;
    }

    bn_init(r);
    /* 按 limb 推进：r = ((r << 32) + limb) mod m，用对齐减法约化 */
    for (i = a->n - 1; i >= 0; i--) {
        int j;
        uint32_t carry = a->limb[i];
        int n = r->n;

        if (n >= BN_LIMBS)
            return -1;
        for (j = 0; j < n; j++) {
            uint32_t tmp = r->limb[j];
            r->limb[j] = carry;
            carry = tmp;
        }
        r->limb[n] = carry;
        r->n = n + 1;
        bn_trim(r);

        while (bn_cmp(r, m) >= 0) {
            int diff = bn_bitlen(r) - bn_bitlen(m);
            Bn ms;

            if (diff < 0)
                break;
            if (bn_lshift_bits(&ms, m, diff) != 0)
                return -1;
            if (bn_cmp(r, &ms) < 0) {
                if (diff == 0) {
                    bn_sub(r, r, m);
                } else if (bn_lshift_bits(&ms, m, diff - 1) != 0) {
                    return -1;
                } else {
                    bn_sub(r, r, &ms);
                }
            } else {
                bn_sub(r, r, &ms);
            }
        }
    }
    return 0;
}

/* 256 位（4×u64）专用二进制扩展欧几里得求逆。
 * 与下面的通用实现数学等价（同一不变量 x*a ≡ u (mod m)），
 * 但把每次迭代的多次整数组扫描换成寄存器级 4 肢运算。 */
static void inv256_half(uint64_t r[4], const uint64_t a[4], const uint64_t m[4])
{
    uint64_t t[4], carry = 0;
    uint64_t mask = (uint64_t)0 - (a[0] & 1u);
    int i;

    for (i = 0; i < 4; i++) {
        unsigned __int128 w =
            (unsigned __int128)a[i] + (m[i] & mask) + carry;
        t[i] = (uint64_t)w;
        carry = (uint64_t)(w >> 64);
    }
    r[0] = (t[0] >> 1) | (t[1] << 63);
    r[1] = (t[1] >> 1) | (t[2] << 63);
    r[2] = (t[2] >> 1) | (t[3] << 63);
    r[3] = (t[3] >> 1) | (carry << 63);
}

static void inv256_sub(uint64_t r[4], const uint64_t a[4], const uint64_t b[4])
{
    uint64_t borrow = 0;
    int i;

    for (i = 0; i < 4; i++) {
        unsigned __int128 w = (unsigned __int128)a[i] - b[i] - borrow;
        r[i] = (uint64_t)w;
        borrow = (uint64_t)(w >> 64) ? 1u : 0u;
    }
}

static void inv256_submod(uint64_t r[4], const uint64_t a[4], const uint64_t b[4],
                          const uint64_t m[4])
{
    uint64_t d[4], s[4], borrow = 0, carry = 0, mask;
    int i;

    for (i = 0; i < 4; i++) {
        unsigned __int128 w = (unsigned __int128)a[i] - b[i] - borrow;
        d[i] = (uint64_t)w;
        borrow = (uint64_t)(w >> 64) ? 1u : 0u;
    }
    for (i = 0; i < 4; i++) {
        unsigned __int128 w = (unsigned __int128)d[i] + m[i] + carry;
        s[i] = (uint64_t)w;
        carry = (uint64_t)(w >> 64);
    }
    mask = (uint64_t)0 - borrow;
    for (i = 0; i < 4; i++)
        r[i] = (d[i] & ~mask) | (s[i] & mask);
}

static int inv256_cmp(const uint64_t a[4], const uint64_t b[4])
{
    int i;

    for (i = 3; i >= 0; i--) {
        if (a[i] != b[i])
            return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

/* 要求 a < m 且 a != 0，m 为奇数；成功返回 0 并写出 r。 */
static int inv256_u64(uint64_t r[4], const uint64_t a[4], const uint64_t m[4])
{
    uint64_t u[4], v[4], x1[4], x2[4];
    int guard = 4096;

    memcpy(u, a, sizeof(u));
    memcpy(v, m, sizeof(v));
    memset(x1, 0, sizeof(x1));
    memset(x2, 0, sizeof(x2));
    x1[0] = 1;

    for (;;) {
        if (u[0] == 1 && (u[1] | u[2] | u[3]) == 0) {
            memcpy(r, x1, sizeof(x1));
            break;
        }
        if (v[0] == 1 && (v[1] | v[2] | v[3]) == 0) {
            memcpy(r, x2, sizeof(x2));
            break;
        }
        if (--guard == 0)
            return -1;
        if ((u[0] & 1u) == 0) {
            u[0] = (u[0] >> 1) | (u[1] << 63);
            u[1] = (u[1] >> 1) | (u[2] << 63);
            u[2] = (u[2] >> 1) | (u[3] << 63);
            u[3] >>= 1;
            inv256_half(x1, x1, m);
        } else if ((v[0] & 1u) == 0) {
            v[0] = (v[0] >> 1) | (v[1] << 63);
            v[1] = (v[1] >> 1) | (v[2] << 63);
            v[2] = (v[2] >> 1) | (v[3] << 63);
            v[3] >>= 1;
            inv256_half(x2, x2, m);
        } else {
            int c = inv256_cmp(u, v);

            if (c == 0)
                return -1; /* u == v != 1，gcd 不是 1 */
            if (c > 0) {
                inv256_sub(u, u, v);
                inv256_submod(x1, x1, x2, m);
            } else {
                inv256_sub(v, v, u);
                inv256_submod(x2, x2, x1, m);
            }
        }
    }
    cl_secure_zero(u, sizeof(u));
    cl_secure_zero(v, sizeof(v));
    cl_secure_zero(x1, sizeof(x1));
    cl_secure_zero(x2, sizeof(x2));
    return 0;
}

int bn_mod_inverse(Bn *r, const Bn *a, const Bn *m)
{
    Bn u, v, x1, x2, sum;
    int ok = 0;

    if (r == NULL || a == NULL || m == NULL)
        return -1;
    if (bn_is_zero(m) || bn_is_one(m))
        return -1;
    if ((m->limb[0] & 1u) == 0)
        return -1;
    if (bn_mod(&u, a, m) != 0 || bn_is_zero(&u))
        return -1;

    /* 256 位模数的专用快路径（ECDSA/SM2 的阶域与素域求逆都落在这里）。 */
    if (m->n == 8) {
        uint64_t mm[4] = {0, 0, 0, 0}, aa[4] = {0, 0, 0, 0}, rr[4];
        int i;

        for (i = 0; i < m->n && i < 8; i++)
            mm[i >> 1] |= (uint64_t)m->limb[i] << (32 * (i & 1));
        for (i = 0; i < u.n && i < 8; i++)
            aa[i >> 1] |= (uint64_t)u.limb[i] << (32 * (i & 1));
        if (inv256_u64(rr, aa, mm) == 0) {
            bn_init(r);
            for (i = 0; i < 4; i++) {
                r->limb[2 * i] = (uint32_t)rr[i];
                r->limb[2 * i + 1] = (uint32_t)(rr[i] >> 32);
            }
            r->n = 8;
            while (r->n > 1 && r->limb[r->n - 1] == 0)
                r->n--;
            cl_secure_zero(rr, sizeof(rr));
            cl_secure_zero(aa, sizeof(aa));
            return 0;
        }
        cl_secure_zero(rr, sizeof(rr));
        cl_secure_zero(aa, sizeof(aa));
    }

    bn_copy(&v, m);
    bn_set_u32(&x1, 1);
    bn_init(&x2);

    while (!bn_is_one(&u) && !bn_is_one(&v)) {
        if ((u.limb[0] & 1u) == 0) {
            bn_shr1(&u, &u);
            if ((x1.limb[0] & 1u) == 0) {
                bn_shr1(&x1, &x1);
            } else {
                if (bn_add(&sum, &x1, m) != 0 && m->n >= BN_LIMBS)
                    goto done;
                bn_shr1(&x1, &sum);
            }
            continue;
        }
        if ((v.limb[0] & 1u) == 0) {
            bn_shr1(&v, &v);
            if ((x2.limb[0] & 1u) == 0) {
                bn_shr1(&x2, &x2);
            } else {
                if (bn_add(&sum, &x2, m) != 0 && m->n >= BN_LIMBS)
                    goto done;
                bn_shr1(&x2, &sum);
            }
            continue;
        }
        if (bn_cmp(&u, &v) == 0)
            break; /* u == v != 1, gcd 不是 1 */
        if (bn_cmp(&u, &v) > 0) {
            bn_sub(&u, &u, &v);
            bn_sub_mod(&x1, &x1, &x2, m);
        } else {
            bn_sub(&v, &v, &u);
            bn_sub_mod(&x2, &x2, &x1, m);
        }
    }

    if (bn_is_one(&u)) {
        bn_copy(r, &x1);
        ok = 1;
    } else if (bn_is_one(&v)) {
        bn_copy(r, &x2);
        ok = 1;
    }

done:
    cl_secure_zero(&u, sizeof(u));
    cl_secure_zero(&v, sizeof(v));
    cl_secure_zero(&x1, sizeof(x1));
    cl_secure_zero(&x2, sizeof(x2));
    cl_secure_zero(&sum, sizeof(sum));
    return ok ? 0 : -1;
}

void bn_add_mod(Bn *r, const Bn *a, const Bn *b, const Bn *m)
{
    (void)bn_add(r, a, b);
    /* a,b < m 时 a+b < 2m, 至多减一次; 循环可兜住未约化输入 */
    while (bn_cmp(r, m) >= 0)
        bn_sub(r, r, m);
}

void bn_sub_mod(Bn *r, const Bn *a, const Bn *b, const Bn *m)
{
    if (bn_cmp(a, b) >= 0) {
        bn_sub(r, a, b);
    } else {
        Bn t;
        bn_sub(&t, m, b);
        bn_add(r, &t, a);
    }
}

/* ------------------------------------------------------------------------- */
/* Montgomery 运算                                                             */
/* ------------------------------------------------------------------------- */
#include "bignum/mont_adx.h"
#include "common/cpu.h"

static void mod_double(Bn *r, const Bn *m)
{
    int n = m->n;
    uint64_t carry = 0;
    uint64_t borrow;
    int i;
    int ge;

    for (i = 0; i < n; i++) {
        uint64_t v = ((uint64_t)r->limb[i] << 1) | carry;
        r->limb[i] = (uint32_t)v;
        carry = v >> 32;
    }
    if (n < BN_LIMBS)
        r->limb[n] = (uint32_t)carry;
    r->n = n + 1;
    bn_trim(r);

    if (carry != 0) {
        ge = 1;
    } else {
        ge = 0;
        for (i = n - 1; i >= 0; i--) {
            if (r->limb[i] != m->limb[i]) {
                ge = r->limb[i] > m->limb[i];
                break;
            }
        }
        if (i < 0)
            ge = 1; /* 相等 */
    }

    if (ge) {
        borrow = 0;
        for (i = 0; i < n; i++) {
            uint64_t v = (uint64_t)r->limb[i] - m->limb[i] - borrow;
            r->limb[i] = (uint32_t)v;
            borrow = (v >> 32) & 1u;
        }
        if (n < BN_LIMBS)
            r->limb[n] = 0;
        bn_trim(r);
    }
}

static void mont_reduce_cond(uint32_t *r, const uint32_t *t, const uint32_t *m,
                             int n)
{
    int j;

    if (t[n] != 0) {
        uint64_t borrow = 0;
        for (j = 0; j < n; j++) {
            uint64_t v = (uint64_t)t[j] - m[j] - borrow;
            r[j] = (uint32_t)v;
            borrow = (v >> 32) & 1u;
        }
        return;
    }

    {
        int ge = 0;
        for (j = n - 1; j >= 0; j--) {
            if (t[j] != m[j]) {
                ge = t[j] > m[j];
                break;
            }
        }
        if (j < 0)
            ge = 1;
        if (ge) {
            uint64_t borrow = 0;
            for (j = 0; j < n; j++) {
                uint64_t v = (uint64_t)t[j] - m[j] - borrow;
                r[j] = (uint32_t)v;
                borrow = (v >> 32) & 1u;
            }
        } else {
            for (j = 0; j < n; j++)
                r[j] = t[j];
        }
    }
}

/* 固定宽度展开：减少循环开销；uint64 累积等价于 mulx 风格 32x32->64 */
#define CL_MONT_INNER(N)                                                       \
    static void mont_mul_raw_##N(uint32_t *r, const uint32_t *a,               \
                                 const uint32_t *b, const uint32_t *m,          \
                                 uint32_t n0inv)                               \
    {                                                                          \
        uint32_t t[(N) + 2];                                                   \
        int i, j;                                                              \
        memset(t, 0, sizeof(t));                                               \
        for (i = 0; i < (N); i++) {                                            \
            uint64_t c = 0;                                                    \
            uint64_t s;                                                        \
            uint32_t bi = b[i];                                                \
            for (j = 0; j < (N); j++) {                                        \
                s = (uint64_t)t[j] + (uint64_t)a[j] * bi + c;                  \
                t[j] = (uint32_t)s;                                            \
                c = s >> 32;                                                   \
            }                                                                  \
            s = (uint64_t)t[(N)] + c;                                          \
            t[(N)] = (uint32_t)s;                                              \
            t[(N) + 1] = (uint32_t)(s >> 32);                                  \
            {                                                                  \
                uint32_t u = t[0] * n0inv;                                     \
                c = 0;                                                         \
                s = (uint64_t)t[0] + (uint64_t)u * m[0];                       \
                c = s >> 32;                                                   \
                for (j = 1; j < (N); j++) {                                    \
                    s = (uint64_t)t[j] + (uint64_t)u * m[j] + c;               \
                    t[j - 1] = (uint32_t)s;                                    \
                    c = s >> 32;                                               \
                }                                                              \
                s = (uint64_t)t[(N)] + c;                                      \
                t[(N)-1] = (uint32_t)s;                                        \
                t[(N)] = (uint32_t)((uint64_t)t[(N) + 1] + (s >> 32));         \
            }                                                                  \
        }                                                                      \
        mont_reduce_cond(r, t, m, (N));                                        \
    }

CL_MONT_INNER(8)  /* P-256 / SM2 */
CL_MONT_INNER(12) /* P-384 */
CL_MONT_INNER(16) /* 512-bit */
CL_MONT_INNER(17) /* P-521 */
CL_MONT_INNER(32) /* RSA-2048 CRT 半模 */
CL_MONT_INNER(64) /* RSA-2048 全模 */

#undef CL_MONT_INNER

static void mont_mul_raw(uint32_t *r, const uint32_t *a, const uint32_t *b,
                         const uint32_t *m, int n, uint32_t n0inv,
                         uint64_t n0inv64)
{
    uint32_t t[BN_LIMBS + 2];
    int i, j;

    /* a/b/m 已按 ctx->n 零扩展，避免再拷一层 */
    if (n0inv64 != 0 && n == 8) {
        cl_mont_mul256(r, a, b, m, n0inv64);
        return;
    }
    if (n0inv64 != 0 && (n == 32 || n == 64)) {
        cl_mont_mul_u32_via64(r, a, b, m, n, n0inv64);
        return;
    }
    if (n == 8) {
        mont_mul_raw_8(r, a, b, m, n0inv);
        return;
    }
    if (n == 12) {
        mont_mul_raw_12(r, a, b, m, n0inv);
        return;
    }
    if (n == 16) {
        mont_mul_raw_16(r, a, b, m, n0inv);
        return;
    }
    if (n == 17) {
        mont_mul_raw_17(r, a, b, m, n0inv);
        return;
    }
    if (n == 32) {
        mont_mul_raw_32(r, a, b, m, n0inv);
        return;
    }
    if (n == 64) {
        mont_mul_raw_64(r, a, b, m, n0inv);
        return;
    }

    memset(t, 0, sizeof(t));

    for (i = 0; i < n; i++) {
        uint64_t c = 0;
        uint64_t s;
        uint32_t bi = b[i];

        for (j = 0; j < n; j++) {
            s = (uint64_t)t[j] + (uint64_t)a[j] * bi + c;
            t[j] = (uint32_t)s;
            c = s >> 32;
        }
        s = (uint64_t)t[n] + c;
        t[n] = (uint32_t)s;
        t[n + 1] = (uint32_t)(s >> 32);

        {
            uint32_t u = t[0] * n0inv;
            c = 0;
            s = (uint64_t)t[0] + (uint64_t)u * m[0];
            c = s >> 32;
            for (j = 1; j < n; j++) {
                s = (uint64_t)t[j] + (uint64_t)u * m[j] + c;
                t[j - 1] = (uint32_t)s;
                c = s >> 32;
            }
            s = (uint64_t)t[n] + c;
            t[n - 1] = (uint32_t)s;
            t[n] = (uint32_t)((uint64_t)t[n + 1] + (s >> 32));
        }
    }

    mont_reduce_cond(r, t, m, n);
}

int mont_init(Mont *ctx, const Bn *m)
{
    uint32_t m0;
    uint32_t x;
    Bn r;
    int i;

    if (m->n == 0 || (m->n == 1 && m->limb[0] <= 1))
        return CryptoErrParam;
    if ((m->limb[0] & 1u) == 0)
        return CryptoErrParam;
    /* mod_double 需要写 limb[n], 因此保留至少一个 limb 的余量 */
    if (m->n >= BN_LIMBS)
        return CryptoErrParam;

    bn_copy(&ctx->mod, m);
    ctx->n = m->n;
    m0 = m->limb[0];
    x = m0;
    for (i = 0; i < 5; i++)
        x *= 2 - m0 * x;
    ctx->n0inv = (uint32_t)0 - x;
    /*
     * 偶数个 32-bit 肢即可使用 uint64 CIOS；RSA CRT 的 n=16（512 位）
     * 与全模 n=32（2048 位）/64（4096 位）都缓存完整模数。
     * n=8 的 ECC 继续使用专用 4×64 路径。
     */
    ctx->mod_u64_n = 0;
    ctx->n0inv64 = 0;
    if (ctx->n == 8) {
        if (cl_mont_mul256_adx_available()) {
            uint64_t m0_64 =
                (uint64_t)m->limb[0] | ((uint64_t)m->limb[1] << 32);
            ctx->n0inv64 = cl_mont_n0_u64(m0_64);
        }
    } else if (ctx->n == 17) {
        /* P-521：17×32 肢 → 9×u64（最高 u64 仅低 32 位），Bn 宽度仍 17 */
        int j;

        for (j = 0; j < 8; j++) {
            ctx->mod_u64[j] = (uint64_t)m->limb[2 * j] |
                              ((uint64_t)m->limb[2 * j + 1] << 32);
        }
        ctx->mod_u64[8] = (uint64_t)m->limb[16];
        ctx->n0inv64 = cl_mont_n0_u64(ctx->mod_u64[0]);
        if (ctx->n0inv64 != 0)
            ctx->mod_u64_n = 9;
    } else if (ctx->n >= 4 && (ctx->n & 1) == 0) {
        int nw = ctx->n / 2;
        int j;

        /* mod_u64[64]：缓存 ≤4096 位模数（含 RSA-3072/4096 全模 verify） */
        if (nw <= 64) {
            for (j = 0; j < nw; j++) {
                ctx->mod_u64[j] =
                    (uint64_t)m->limb[2 * j] |
                    ((uint64_t)m->limb[2 * j + 1] << 32);
            }
            ctx->n0inv64 = cl_mont_n0_u64(ctx->mod_u64[0]);
            if (ctx->n0inv64 != 0)
                ctx->mod_u64_n = nw;
        }
    }

    {
        /* P-521 u64 路径按 9×64 工作，R=2^576（而非 17×32 的 2^544） */
        int rbits = 32 * ctx->n;

        if (ctx->n == 17 && ctx->mod_u64_n == 9)
            rbits = 64 * 9;

        bn_set_u32(&r, 1);
        for (i = 0; i < rbits; i++)
            mod_double(&r, m);
        bn_copy(&ctx->one, &r);

        for (i = 0; i < rbits; i++)
            mod_double(&r, m);
        bn_copy(&ctx->rr, &r);
    }

    cl_secure_zero(&r, sizeof(r));
    return CryptoOK;
}

static void mont_store_full(Bn *r, const uint32_t *out, int n)
{
    memcpy(r->limb, out, sizeof(uint32_t) * (size_t)n);
    if (n < BN_LIMBS)
        memset(r->limb + n, 0, sizeof(uint32_t) * (size_t)(BN_LIMBS - n));
    r->n = n; /* 满宽，供链式 mont_mul */
}

static void mont_store(Bn *r, const uint32_t *out, int n)
{
    mont_store_full(r, out, n);
    bn_trim(r);
}

static void mont_load_pad(uint32_t *dst, const Bn *a, int n)
{
    int an = a->n;

    if (an > n)
        an = n;
    if (an > 0)
        memcpy(dst, a->limb, sizeof(uint32_t) * (size_t)an);
    if (an < n)
        memset(dst + an, 0, sizeof(uint32_t) * (size_t)(n - an));
}

/* 偶肢 u64，或 P-521 的 17→18 补零 u64 */
static int mont_use_u64(const Mont *ctx)
{
    if (ctx->mod_u64_n <= 0 || ctx->mod_u64_n > 64 || ctx->n0inv64 == 0)
        return 0;
    if (ctx->n == 2 * ctx->mod_u64_n)
        return 1;
    /* P-521：9×u64 对应 18 肢工作宽，Bn 仍 17 */
    if (ctx->n == 17 && ctx->mod_u64_n == 9)
        return 1;
    return 0;
}

static void mont_mul_u64_dispatch(uint32_t *out, const uint32_t *a,
                                  const uint32_t *b, const Mont *ctx)
{
    if (ctx->n == 17 && ctx->mod_u64_n == 9) {
        uint32_t aa[18], bb[18], oo[18];

        memcpy(aa, a, sizeof(uint32_t) * 17);
        aa[17] = 0;
        memcpy(bb, b, sizeof(uint32_t) * 17);
        bb[17] = 0;
        cl_mont_mul_u32_via64_m64(oo, aa, bb, ctx->mod_u64, 18, ctx->n0inv64);
        memcpy(out, oo, sizeof(uint32_t) * 17);
        return;
    }
    cl_mont_mul_u32_via64_m64(out, a, b, ctx->mod_u64, ctx->n, ctx->n0inv64);
}

void mont_to(Bn *r, const Bn *a, const Mont *ctx)
{
    uint32_t out[BN_LIMBS];
    uint32_t aa[BN_LIMBS];

    mont_load_pad(aa, a, ctx->n);
    if (ctx->n == 8 && ctx->n0inv64 != 0)
        cl_mont_mul256(out, aa, ctx->rr.limb, ctx->mod.limb, ctx->n0inv64);
    else if (mont_use_u64(ctx))
        mont_mul_u64_dispatch(out, aa, ctx->rr.limb, ctx);
    else
        mont_mul_raw(out, aa, ctx->rr.limb, ctx->mod.limb, ctx->n, ctx->n0inv,
                     ctx->n0inv64);
    mont_store_full(r, out, ctx->n);
}

void mont_from(Bn *r, const Bn *a, const Mont *ctx)
{
    uint32_t one[BN_LIMBS];
    uint32_t out[BN_LIMBS];
    uint32_t aa[BN_LIMBS];

    memset(one, 0, sizeof(one));
    one[0] = 1;
    mont_load_pad(aa, a, ctx->n);
    if (ctx->n == 8 && ctx->n0inv64 != 0)
        cl_mont_mul256(out, aa, one, ctx->mod.limb, ctx->n0inv64);
    else if (mont_use_u64(ctx))
        mont_mul_u64_dispatch(out, aa, one, ctx);
    else
        mont_mul_raw(out, aa, one, ctx->mod.limb, ctx->n, ctx->n0inv,
                     ctx->n0inv64);
    mont_store(r, out, ctx->n);
}

void mont_mul(Bn *r, const Bn *a, const Bn *b, const Mont *ctx)
{
    uint32_t out[BN_LIMBS];
    uint32_t aa[BN_LIMBS], bb[BN_LIMBS];

    mont_load_pad(aa, a, ctx->n);
    mont_load_pad(bb, b, ctx->n);
    if (ctx->n == 8 && ctx->n0inv64 != 0)
        cl_mont_mul256(out, aa, bb, ctx->mod.limb, ctx->n0inv64);
    else if (mont_use_u64(ctx))
        mont_mul_u64_dispatch(out, aa, bb, ctx);
    else
        mont_mul_raw(out, aa, bb, ctx->mod.limb, ctx->n, ctx->n0inv,
                     ctx->n0inv64);
    mont_store_full(r, out, ctx->n);
}

void mont_sqr(Bn *r, const Bn *a, const Mont *ctx)
{
    uint32_t aa[BN_LIMBS];
    uint32_t out[BN_LIMBS];

    mont_load_pad(aa, a, ctx->n);
    if (ctx->n0inv64 != 0 && ctx->n == 8) {
        cl_mont_sqr256(out, aa, ctx->mod.limb, ctx->n0inv64);
        mont_store_full(r, out, 8);
        return;
    }
    if (mont_use_u64(ctx)) {
        mont_mul_u64_dispatch(out, aa, aa, ctx);
        mont_store_full(r, out, ctx->n);
        return;
    }
    mont_mul(r, a, a, ctx);
}

void mont_add(Bn *r, const Bn *a, const Bn *b, const Mont *ctx)
{
    bn_add_mod(r, a, b, &ctx->mod);
}

void mont_sub(Bn *r, const Bn *a, const Bn *b, const Mont *ctx)
{
    bn_sub_mod(r, a, b, &ctx->mod);
}

void mont_set_one(Bn *r, const Mont *ctx)
{
    bn_copy(r, &ctx->one);
}

static void bn_limbs_to_u64(uint64_t *out, const uint32_t *in, int nw)
{
    int i;

    for (i = 0; i < nw; i++)
        out[i] = (uint64_t)in[2 * i] | ((uint64_t)in[2 * i + 1] << 32);
}

static void u64_to_bn_limbs(uint32_t *out, const uint64_t *in, int nw)
{
    int i;

    for (i = 0; i < nw; i++) {
        out[2 * i] = (uint32_t)in[i];
        out[2 * i + 1] = (uint32_t)(in[i] >> 32);
    }
}

/* RSA 半模/全模：全程 uint64 + almost-Mont，避免反复 u32 拆装 */
static int bn_mod_exp_mont_u64(Bn *r, const Bn *base, const Bn *exp,
                               const Mont *ctx)
{
    /* nw≥16（RSA-2048+ CRT）用 7 位窗；其余 6 位 */
    enum { WIN_MAX = 7, TAB = 1 << (WIN_MAX - 1) };
    const int nw = ctx->mod_u64_n;
    const int win = (nw >= 16) ? 7 : 6;
    const int tab_n = 1 << (win - 1);
    const uint64_t *m = ctx->mod_u64;
    const uint64_t n0 = ctx->n0inv64;
    uint64_t tab[TAB][64];
    uint64_t base_m[64], base2[64], acc[64], tmp[64];
    uint64_t one[64];
    Bn tmp_bn;
    int bits, i, t;

    if (nw <= 0 || nw > 64)
        return CryptoErrInternal;

    mont_to(&tmp_bn, base, ctx);
    bn_limbs_to_u64(base_m, tmp_bn.limb, nw);
    for (i = nw; i < 64; i++)
        base_m[i] = 0;

    bn_limbs_to_u64(one, ctx->one.limb, nw);
    memcpy(tab[0], base_m, sizeof(uint64_t) * (size_t)nw);
    cl_mont_sqr_u64(base2, base_m, m, nw, n0, 1);
    for (t = 1; t < tab_n; t++)
        cl_mont_mul_u64(tab[t], tab[t - 1], base2, m, nw, n0, 1);

    memcpy(acc, one, sizeof(uint64_t) * (size_t)nw);
    bits = bn_bitlen(exp);
    i = bits - 1;
    while (i >= 0) {
        if (!bn_get_bit(exp, i)) {
            cl_mont_sqr_u64(acc, acc, m, nw, n0, 1);
            i--;
            continue;
        }
        {
            int l = i - win + 1;
            int val;
            int s;

            if (l < 0)
                l = 0;
            while (!bn_get_bit(exp, l))
                l++;
            val = 0;
            for (s = i; s >= l; s--) {
                cl_mont_sqr_u64(acc, acc, m, nw, n0, 1);
                val = (val << 1) | bn_get_bit(exp, s);
            }
            cl_mont_mul_u64(acc, acc, tab[val >> 1], m, nw, n0, 1);
            i = l - 1;
        }
    }

    /* mont_from：×1，同时把 almost 链收尾到 [0,m) */
    {
        uint64_t uone[32];

        memset(uone, 0, sizeof(uone));
        uone[0] = 1;
        cl_mont_mul_u64(tmp, acc, uone, m, nw, n0, 0);
    }
    memset(tmp_bn.limb, 0, sizeof(tmp_bn.limb));
    u64_to_bn_limbs(tmp_bn.limb, tmp, nw);
    tmp_bn.n = ctx->n;
    while (tmp_bn.n > 0 && tmp_bn.limb[tmp_bn.n - 1] == 0)
        tmp_bn.n--;
    bn_copy(r, &tmp_bn);

    cl_secure_zero(tab, sizeof(tab));
    cl_secure_zero(base_m, sizeof(base_m));
    cl_secure_zero(base2, sizeof(base2));
    cl_secure_zero(acc, sizeof(acc));
    cl_secure_zero(tmp, sizeof(tmp));
    cl_secure_zero(&tmp_bn, sizeof(tmp_bn));
    return CryptoOK;
}

/*
 * RSA CRT 因子 AVX512-IFMA 路径：全程 radix 2^52。
 * R' = 2^(52*n52)，相对 R = 2^(64*n64) 的换基 extra = 52*n52-64*n64。
 */
static int bn_mod_exp_mont_ifma52(Bn *r, const Bn *base, const Bn *exp,
                                  const Mont *ctx)
{
    /* 半模≥40（RSA-4096 CRT）用 7 位滑动窗；其余 6 位 */
    enum { WIN_MAX = 7, TAB = 1 << (WIN_MAX - 1) };
    const int n64 = ctx->mod_u64_n;
    const int n52 = cl_ifma_n52_for_n64(n64);
    const int extra = 52 * n52 - 64 * n64;
    uint64_t m52[CL_IFMA_LIMBS_MAX];
    uint64_t one52[CL_IFMA_LIMBS_MAX];
    uint64_t rr52[CL_IFMA_LIMBS_MAX];
    uint64_t tab[TAB][CL_IFMA_LIMBS_MAX];
    uint64_t acc[CL_IFMA_LIMBS_MAX];
    uint64_t b52[CL_IFMA_LIMBS_MAX];
    uint64_t b2[CL_IFMA_LIMBS_MAX];
    uint64_t out52[CL_IFMA_LIMBS_MAX];
    uint64_t buf[CL_IFMA_N64_MAX];
    uint64_t n0 = cl_ifma_n0_52(ctx->n0inv64);
    Bn tmp;
    int bits, i, t, win, tabn;
    size_t limb_bytes;

    if (n52 <= 0 || extra < 0 || n64 <= 0 || n64 > CL_IFMA_N64_MAX)
        return CryptoErrInternal;

    win = (n52 >= 40) ? 7 : 6;
    tabn = 1 << (win - 1);
    limb_bytes = sizeof(uint64_t) * (size_t)n52;
    cl_ifma_to52_n(m52, ctx->mod_u64, n52, n64);

    bn_copy(&tmp, &ctx->one);
    for (i = 0; i < extra; i++)
        mod_double(&tmp, &ctx->mod);
    bn_limbs_to_u64(buf, tmp.limb, n64);
    cl_ifma_to52_n(one52, buf, n52, n64);

    bn_copy(&tmp, &ctx->rr);
    for (i = 0; i < 2 * extra; i++)
        mod_double(&tmp, &ctx->mod);
    bn_limbs_to_u64(buf, tmp.limb, n64);
    cl_ifma_to52_n(rr52, buf, n52, n64);

    bn_limbs_to_u64(buf, base->limb, n64);
    cl_ifma_to52_n(b52, buf, n52, n64);
    cl_ifma_mul52_n(b52, b52, rr52, m52, n52, n0, 1);

    memcpy(tab[0], b52, limb_bytes);
    cl_ifma_sqr52_n(b2, b52, m52, n52, n0, 1);
    for (t = 1; t < tabn; t++)
        cl_ifma_mul52_n(tab[t], tab[t - 1], b2, m52, n52, n0, 1);

    memcpy(acc, one52, limb_bytes);
    bits = bn_bitlen(exp);
    i = bits - 1;
    while (i >= 0) {
        if (!bn_get_bit(exp, i)) {
            cl_ifma_sqr52_n(acc, acc, m52, n52, n0, 1);
            i--;
            continue;
        }
        {
            int l = i - win + 1;
            int val = 0;
            int s;

            if (l < 0)
                l = 0;
            while (!bn_get_bit(exp, l))
                l++;
            for (s = i; s >= l; s--) {
                cl_ifma_sqr52_n(acc, acc, m52, n52, n0, 1);
                val = (val << 1) | bn_get_bit(exp, s);
            }
            cl_ifma_mul52_n(acc, acc, tab[val >> 1], m52, n52, n0, 1);
            i = l - 1;
        }
    }

    {
        uint64_t onept[CL_IFMA_LIMBS_MAX];

        memset(onept, 0, limb_bytes);
        onept[0] = 1;
        cl_ifma_mul52_n(out52, acc, onept, m52, n52, n0, 0);
    }
    cl_ifma_from52_n(buf, out52, n52, n64);
    memset(tmp.limb, 0, sizeof(tmp.limb));
    u64_to_bn_limbs(tmp.limb, buf, n64);
    tmp.n = ctx->n;
    while (tmp.n > 0 && tmp.limb[tmp.n - 1] == 0)
        tmp.n--;
    bn_copy(r, &tmp);

    cl_secure_zero(m52, sizeof(m52));
    cl_secure_zero(one52, sizeof(one52));
    cl_secure_zero(rr52, sizeof(rr52));
    cl_secure_zero(tab, sizeof(tab));
    cl_secure_zero(acc, sizeof(acc));
    cl_secure_zero(b52, sizeof(b52));
    cl_secure_zero(b2, sizeof(b2));
    cl_secure_zero(out52, sizeof(out52));
    cl_secure_zero(buf, sizeof(buf));
    cl_secure_zero(&tmp, sizeof(tmp));
    return CryptoOK;
}

/*
 * CRT 双流模幂：p/q 两条链同步推进，共用 IFMA 双流内核的轮循环。
 *
 * 单流内核的瓶颈是每轮 u 的串行链（取低肢→imul→广播→madd52），
 * 两流交织后这条链被摊掉，代价是每轮多一倍向量工作量。
 * 窗口：n52=20 用 5 位，n52=30 用 6 位；平方/双非零乘走双流。
 */
int bn_mod_exp_mont_crt2(Bn *rp, Bn *rq, const Bn *bp, const Bn *bq,
                         const Bn *ep, const Bn *eq, const Mont *ctxp,
                         const Mont *ctxq)
{
    enum { WIN_MAX = 6, TABW = 1 << WIN_MAX, CRT52 = 40, CRT64 = 32 };
    int n64, n52, extra, WIN;
    uint64_t mp[CRT52], mq[CRT52];
    uint64_t onep[CRT52], oneq[CRT52];
    uint64_t rrp[CRT52], rrq[CRT52];
    uint64_t tp[TABW][CRT52], tq[TABW][CRT52];
    uint64_t ap[CRT52], aq[CRT52];
    uint64_t one[CRT52];
    uint64_t buf[CRT64];
    uint64_t n0p, n0q;
    Bn tmp;
    int bits, i, lo, w, t;
    size_t limb_bytes;

    if (rp == NULL || rq == NULL || bp == NULL || bq == NULL || ep == NULL ||
        eq == NULL || ctxp == NULL || ctxq == NULL)
        return CryptoErrParam;
    if (ctxp->mod_u64_n != ctxq->mod_u64_n || ctxp->n0inv64 == 0 ||
        ctxq->n0inv64 == 0)
        return CryptoErrParam;
    n64 = ctxp->mod_u64_n;
    n52 = cl_ifma_n52_for_n64(n64);
    if (n52 <= 0 || n52 > CRT52 || n64 > CRT64)
        return CryptoErrParam;
    extra = 52 * n52 - 64 * n64;
    if (extra < 0)
        return CryptoErrInternal;
    /* 20：WIN=5；30/40：WIN=6（40 表项仍适于 L1） */
    WIN = (n52 >= 30) ? 6 : 5;
    limb_bytes = sizeof(uint64_t) * (size_t)n52;

    n0p = cl_ifma_n0_52(ctxp->n0inv64);
    n0q = cl_ifma_n0_52(ctxq->n0inv64);

    cl_ifma_to52_n(mp, ctxp->mod_u64, n52, n64);
    cl_ifma_to52_n(mq, ctxq->mod_u64, n52, n64);

    bn_copy(&tmp, &ctxp->one);
    for (i = 0; i < extra; i++)
        mod_double(&tmp, &ctxp->mod);
    bn_limbs_to_u64(buf, tmp.limb, n64);
    cl_ifma_to52_n(onep, buf, n52, n64);

    bn_copy(&tmp, &ctxq->one);
    for (i = 0; i < extra; i++)
        mod_double(&tmp, &ctxq->mod);
    bn_limbs_to_u64(buf, tmp.limb, n64);
    cl_ifma_to52_n(oneq, buf, n52, n64);

    bn_copy(&tmp, &ctxp->rr);
    for (i = 0; i < 2 * extra; i++)
        mod_double(&tmp, &ctxp->mod);
    bn_limbs_to_u64(buf, tmp.limb, n64);
    cl_ifma_to52_n(rrp, buf, n52, n64);

    bn_copy(&tmp, &ctxq->rr);
    for (i = 0; i < 2 * extra; i++)
        mod_double(&tmp, &ctxq->mod);
    bn_limbs_to_u64(buf, tmp.limb, n64);
    cl_ifma_to52_n(rrq, buf, n52, n64);

    bn_limbs_to_u64(buf, bp->limb, n64);
    cl_ifma_to52_n(ap, buf, n52, n64);
    bn_limbs_to_u64(buf, bq->limb, n64);
    cl_ifma_to52_n(aq, buf, n52, n64);
    cl_ifma_mul52x2_n(ap, ap, rrp, mp, n0p, aq, aq, rrq, mq, n0q, n52, 1);

    memcpy(tp[0], onep, limb_bytes);
    memcpy(tq[0], oneq, limb_bytes);
    for (t = 1; t < (1 << WIN); t++)
        cl_ifma_mul52x2_n(tp[t], tp[t - 1], ap, mp, n0p, tq[t], tq[t - 1], aq,
                          mq, n0q, n52, 1);

    memcpy(ap, onep, limb_bytes);
    memcpy(aq, oneq, limb_bytes);

    bits = bn_bitlen(ep);
    if (bn_bitlen(eq) > bits)
        bits = bn_bitlen(eq);

    i = bits - 1;
    while (i >= 0) {
        int dp = 0, dq = 0;

        lo = i - WIN + 1;
        if (lo < 0)
            lo = 0;
        if (i != bits - 1)
            cl_ifma_sqr52x2_n_times(ap, mp, n0p, aq, mq, n0q, n52, i - lo + 1,
                                    1);
        for (w = i; w >= lo; w--) {
            dp = (dp << 1) | bn_get_bit(ep, w);
            dq = (dq << 1) | bn_get_bit(eq, w);
        }
        if (dp != 0 && dq != 0)
            cl_ifma_mul52x2_n(ap, ap, tp[dp], mp, n0p, aq, aq, tq[dq], mq, n0q,
                              n52, 1);
        else if (dp != 0)
            cl_ifma_mul52_n(ap, ap, tp[dp], mp, n52, n0p, 1);
        else if (dq != 0)
            cl_ifma_mul52_n(aq, aq, tq[dq], mq, n52, n0q, 1);
        i = lo - 1;
    }

    memset(one, 0, limb_bytes);
    one[0] = 1;
    /* 出 Montgomery：完全约减 */
    cl_ifma_mul52x2_n(ap, ap, one, mp, n0p, aq, aq, one, mq, n0q, n52, 0);

    cl_ifma_from52_n(buf, ap, n52, n64);
    memset(tmp.limb, 0, sizeof(tmp.limb));
    u64_to_bn_limbs(tmp.limb, buf, n64);
    tmp.n = ctxp->n;
    while (tmp.n > 0 && tmp.limb[tmp.n - 1] == 0)
        tmp.n--;
    bn_copy(rp, &tmp);

    cl_ifma_from52_n(buf, aq, n52, n64);
    memset(tmp.limb, 0, sizeof(tmp.limb));
    u64_to_bn_limbs(tmp.limb, buf, n64);
    tmp.n = ctxq->n;
    while (tmp.n > 0 && tmp.limb[tmp.n - 1] == 0)
        tmp.n--;
    bn_copy(rq, &tmp);

    cl_secure_zero(mp, sizeof(mp));
    cl_secure_zero(mq, sizeof(mq));
    cl_secure_zero(onep, sizeof(onep));
    cl_secure_zero(oneq, sizeof(oneq));
    cl_secure_zero(rrp, sizeof(rrp));
    cl_secure_zero(rrq, sizeof(rrq));
    cl_secure_zero(tp, sizeof(tp));
    cl_secure_zero(tq, sizeof(tq));
    cl_secure_zero(ap, sizeof(ap));
    cl_secure_zero(aq, sizeof(aq));
    cl_secure_zero(buf, sizeof(buf));
    cl_secure_zero(&tmp, sizeof(tmp));
    return CryptoOK;
}

int bn_mod_exp_mont(Bn *r, const Bn *base, const Bn *exp, const Mont *ctx)
{
    /* 7-bit 滑动窗口：预计算奇数倍 base^{1,3,...,127} */
    enum { WIN = 7, TAB = 1 << (WIN - 1) };
    Bn base_m;
    Bn base2;
    Bn tab[TAB];
    Bn acc;
    int bits;
    int i;
    int t;

    if (ctx == NULL || ctx->n <= 0)
        return CryptoErrParam;

    if (bn_is_zero(exp)) {
        bn_set_u32(r, 1);
        return CryptoOK;
    }

    if (ctx->mod_u64_n > 0 && ctx->n0inv64 != 0 &&
        cl_ifma_n52_for_n64(ctx->mod_u64_n) > 0) {
        if (cl_mont_ifma_available())
            return bn_mod_exp_mont_ifma52(r, base, exp, ctx);
        return bn_mod_exp_mont_u64(r, base, exp, ctx);
    }

    mont_to(&base_m, base, ctx);
    bn_copy(&tab[0], &base_m);
    mont_sqr(&base2, &base_m, ctx);
    for (t = 1; t < TAB; t++)
        mont_mul(&tab[t], &tab[t - 1], &base2, ctx);

    bn_copy(&acc, &ctx->one);
    bits = bn_bitlen(exp);
    i = bits - 1;
    while (i >= 0) {
        if (!bn_get_bit(exp, i)) {
            mont_sqr(&acc, &acc, ctx);
            i--;
            continue;
        }
        {
            int l = i - WIN + 1;
            int val;
            int s;

            if (l < 0)
                l = 0;
            while (!bn_get_bit(exp, l))
                l++;
            val = 0;
            for (s = i; s >= l; s--) {
                mont_sqr(&acc, &acc, ctx);
                val = (val << 1) | bn_get_bit(exp, s);
            }
            /* val 为奇数 */
            mont_mul(&acc, &acc, &tab[val >> 1], ctx);
            i = l - 1;
        }
    }
    mont_from(r, &acc, ctx);

    cl_secure_zero(&base_m, sizeof(base_m));
    cl_secure_zero(&base2, sizeof(base2));
    cl_secure_zero(tab, sizeof(tab));
    cl_secure_zero(&acc, sizeof(acc));
    return CryptoOK;
}

int bn_mod_exp_u32_mont(Bn *r, const Bn *base, uint32_t exp, const Mont *ctx)
{
    Bn base_m;
    Bn acc;
    int i;

    if (ctx == NULL || ctx->n <= 0)
        return CryptoErrParam;
    if (exp == 0) {
        bn_set_u32(r, 1);
        return CryptoOK;
    }
    if (exp == 1) {
        bn_mod(r, base, &ctx->mod);
        return CryptoOK;
    }

    /* 热路径：RSA e=65537 = 2^16+1 → 16 次平方 + 1 次乘 */
    if (exp == 65537u) {
        const int n64 = ctx->mod_u64_n;
        const int n52 = cl_ifma_n52_for_n64(n64);

        if (n64 > 0 && ctx->n0inv64 != 0 && n52 > 0 &&
            cl_mont_ifma_available()) {
            const int extra = 52 * n52 - 64 * n64;
            uint64_t m52[CL_IFMA_LIMBS_MAX];
            uint64_t rr52[CL_IFMA_LIMBS_MAX];
            uint64_t ac[CL_IFMA_LIMBS_MAX];
            uint64_t bm[CL_IFMA_LIMBS_MAX];
            uint64_t onept[CL_IFMA_LIMBS_MAX];
            uint64_t buf[CL_IFMA_N64_MAX];
            uint64_t n0 = cl_ifma_n0_52(ctx->n0inv64);
            Bn tmp;
            size_t limb_bytes = sizeof(uint64_t) * (size_t)n52;

            cl_ifma_to52_n(m52, ctx->mod_u64, n52, n64);
            bn_copy(&tmp, &ctx->rr);
            for (i = 0; i < 2 * extra; i++)
                mod_double(&tmp, &ctx->mod);
            bn_limbs_to_u64(buf, tmp.limb, n64);
            cl_ifma_to52_n(rr52, buf, n52, n64);

            bn_limbs_to_u64(buf, base->limb, n64);
            cl_ifma_to52_n(bm, buf, n52, n64);
            cl_ifma_mul52_n(bm, bm, rr52, m52, n52, n0, 1);
            memcpy(ac, bm, limb_bytes);
            for (i = 0; i < 16; i++)
                cl_ifma_sqr52_n(ac, ac, m52, n52, n0, 1);
            cl_ifma_mul52_n(ac, ac, bm, m52, n52, n0, 1);
            memset(onept, 0, limb_bytes);
            onept[0] = 1;
            cl_ifma_mul52_n(ac, ac, onept, m52, n52, n0, 0);
            cl_ifma_from52_n(buf, ac, n52, n64);
            memset(tmp.limb, 0, sizeof(tmp.limb));
            u64_to_bn_limbs(tmp.limb, buf, n64);
            tmp.n = ctx->n;
            while (tmp.n > 0 && tmp.limb[tmp.n - 1] == 0)
                tmp.n--;
            bn_copy(r, &tmp);
            cl_secure_zero(m52, sizeof(m52));
            cl_secure_zero(rr52, sizeof(rr52));
            cl_secure_zero(ac, sizeof(ac));
            cl_secure_zero(bm, sizeof(bm));
            cl_secure_zero(buf, sizeof(buf));
            cl_secure_zero(&tmp, sizeof(tmp));
            return CryptoOK;
        }
        if (n64 > 0 && n64 <= 64 && ctx->n0inv64 != 0) {
            uint64_t bm[64], ac[64], tmp[64], uone[64];
            Bn tmp_bn;

            /* 中间 almost=1（跳过条件减），最后一次 mul 出规范代表 */
            mont_to(&tmp_bn, base, ctx);
            bn_limbs_to_u64(bm, tmp_bn.limb, n64);
            memcpy(ac, bm, sizeof(uint64_t) * (size_t)n64);
            for (i = 0; i < 16; i++)
                cl_mont_sqr_u64(ac, ac, ctx->mod_u64, n64, ctx->n0inv64, 1);
            cl_mont_mul_u64(ac, ac, bm, ctx->mod_u64, n64, ctx->n0inv64, 1);
            memset(uone, 0, sizeof(uone));
            uone[0] = 1;
            cl_mont_mul_u64(tmp, ac, uone, ctx->mod_u64, n64, ctx->n0inv64, 0);
            memcpy(ac, tmp, sizeof(uint64_t) * (size_t)n64);
            memset(tmp_bn.limb, 0, sizeof(tmp_bn.limb));
            u64_to_bn_limbs(tmp_bn.limb, ac, n64);
            tmp_bn.n = ctx->n;
            while (tmp_bn.n > 0 && tmp_bn.limb[tmp_bn.n - 1] == 0)
                tmp_bn.n--;
            bn_copy(r, &tmp_bn);
            cl_secure_zero(bm, sizeof(bm));
            cl_secure_zero(ac, sizeof(ac));
            cl_secure_zero(tmp, sizeof(tmp));
            cl_secure_zero(&tmp_bn, sizeof(tmp_bn));
            return CryptoOK;
        }
        mont_to(&base_m, base, ctx);
        bn_copy(&acc, &base_m);
        for (i = 0; i < 16; i++)
            mont_sqr(&acc, &acc, ctx);
        mont_mul(&acc, &acc, &base_m, ctx);
        mont_from(r, &acc, ctx);
        cl_secure_zero(&base_m, sizeof(base_m));
        cl_secure_zero(&acc, sizeof(acc));
        return CryptoOK;
    }

    {
        Bn e;

        bn_set_u32(&e, exp);
        return bn_mod_exp_mont(r, base, &e, ctx);
    }
}

int bn_mod_exp(Bn *r, const Bn *base, const Bn *exp, const Bn *m)
{
    Mont ctx;
    int rc;

    if (m->n == 0 || (m->n == 1 && m->limb[0] <= 1))
        return CryptoErrParam;

    rc = mont_init(&ctx, m);
    if (rc != CryptoOK)
        return rc;
    rc = bn_mod_exp_mont(r, base, exp, &ctx);
    cl_secure_zero(&ctx, sizeof(ctx));
    return rc;
}

/* ------------------------------------------------------------------------- */
/* 随机数与素性检测                                                            */
/* ------------------------------------------------------------------------- */

static int bn_random_bits(Bn *r, int bits, int force_top_two, int force_odd)
{
    uint8_t buf[BN_LIMBS * 4];
    size_t bytes = (size_t)((bits + 7) / 8);
    int attempt;

    if (bits <= 0 || bits > BN_BITS)
        return CryptoErrParam;

    for (attempt = 0; attempt < 1000; attempt++) {
        int extra;
        uint32_t bit;

        if (cl_random_bytes(buf, bytes) != CryptoOK)
            return CryptoErrRandom;

        extra = (int)(bytes * 8) - bits;
        if (extra > 0)
            buf[0] &= (uint8_t)(0xffu >> extra);

        if (bn_from_bytes(r, buf, bytes) != 0)
            continue;

        if (force_top_two) {
            for (bit = 1; bit <= 2; bit++) {
                int pos = bits - (int)bit;
                if (pos >= 0)
                    r->limb[pos / 32] |= (uint32_t)1u << (pos % 32);
            }
            r->n = (bits + 31) / 32;
            bn_trim(r);
        }
        if (force_odd)
            r->limb[0] |= 1u;

        if (bn_bitlen(r) == bits)
            return CryptoOK;
    }
    return CryptoErrRandom;
}

int bn_random_below(Bn *r, const Bn *m)
{
    int bits = bn_bitlen(m);
    uint8_t buf[BN_LIMBS * 4];
    size_t bytes;
    int attempt;

    if (bn_is_zero(m))
        return CryptoErrParam;

    bytes = (size_t)((bits + 7) / 8);
    for (attempt = 0; attempt < 1000; attempt++) {
        int extra;
        if (cl_random_bytes(buf, bytes) != CryptoOK)
            return CryptoErrRandom;
        extra = (int)(bytes * 8) - bits;
        if (extra > 0)
            buf[0] &= (uint8_t)(0xffu >> extra);
        if (bn_from_bytes(r, buf, bytes) != 0)
            continue;
        if (bn_cmp(r, m) < 0)
            return CryptoOK;
    }
    return CryptoErrRandom;
}

/* 奇数素数至 5000，试除可砍掉绝大部分合数 */
static const uint32_t SMALL_PRIMES[] = {
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41,
    43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227,
    229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283,
    293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367,
    373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439,
    443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509,
    521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599,
    601, 607, 613, 617, 619, 631, 641, 643, 647, 653, 659, 661,
    673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751,
    757, 761, 769, 773, 787, 797, 809, 811, 821, 823, 827, 829,
    839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919,
    929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997, 1009,
    1013, 1019, 1021, 1031, 1033, 1039, 1049, 1051, 1061, 1063, 1069, 1087,
    1091, 1093, 1097, 1103, 1109, 1117, 1123, 1129, 1151, 1153, 1163, 1171,
    1181, 1187, 1193, 1201, 1213, 1217, 1223, 1229, 1231, 1237, 1249, 1259,
    1277, 1279, 1283, 1289, 1291, 1297, 1301, 1303, 1307, 1319, 1321, 1327,
    1361, 1367, 1373, 1381, 1399, 1409, 1423, 1427, 1429, 1433, 1439, 1447,
    1451, 1453, 1459, 1471, 1481, 1483, 1487, 1489, 1493, 1499, 1511, 1523,
    1531, 1543, 1549, 1553, 1559, 1567, 1571, 1579, 1583, 1597, 1601, 1607,
    1609, 1613, 1619, 1621, 1627, 1637, 1657, 1663, 1667, 1669, 1693, 1697,
    1699, 1709, 1721, 1723, 1733, 1741, 1747, 1753, 1759, 1777, 1783, 1787,
    1789, 1801, 1811, 1823, 1831, 1847, 1861, 1867, 1871, 1873, 1877, 1879,
    1889, 1901, 1907, 1913, 1931, 1933, 1949, 1951, 1973, 1979, 1987, 1993,
    1997, 1999, 2003, 2011, 2017, 2027, 2029, 2039, 2053, 2063, 2069, 2081,
    2083, 2087, 2089, 2099, 2111, 2113, 2129, 2131, 2137, 2141, 2143, 2153,
    2161, 2179, 2203, 2207, 2213, 2221, 2237, 2239, 2243, 2251, 2267, 2269,
    2273, 2281, 2287, 2293, 2297, 2309, 2311, 2333, 2339, 2341, 2347, 2351,
    2357, 2371, 2377, 2381, 2383, 2389, 2393, 2399, 2411, 2417, 2423, 2437,
    2441, 2447, 2459, 2467, 2473, 2477, 2503, 2521, 2531, 2539, 2543, 2549,
    2551, 2557, 2579, 2591, 2593, 2609, 2617, 2621, 2633, 2647, 2657, 2659,
    2663, 2671, 2677, 2683, 2687, 2689, 2693, 2699, 2707, 2711, 2713, 2719,
    2729, 2731, 2741, 2749, 2753, 2767, 2777, 2789, 2791, 2797, 2801, 2803,
    2819, 2833, 2837, 2843, 2851, 2857, 2861, 2879, 2887, 2897, 2903, 2909,
    2917, 2927, 2939, 2953, 2957, 2963, 2969, 2971, 2999, 3001, 3011, 3019,
    3023, 3037, 3041, 3049, 3061, 3067, 3079, 3083, 3089, 3109, 3119, 3121,
    3137, 3163, 3167, 3169, 3181, 3187, 3191, 3203, 3209, 3217, 3221, 3229,
    3251, 3253, 3257, 3259, 3271, 3299, 3301, 3307, 3313, 3319, 3323, 3329,
    3331, 3343, 3347, 3359, 3361, 3371, 3373, 3389, 3391, 3407, 3413, 3433,
    3449, 3457, 3461, 3463, 3467, 3469, 3491, 3499, 3511, 3517, 3527, 3529,
    3533, 3539, 3541, 3547, 3557, 3559, 3571, 3581, 3583, 3593, 3607, 3613,
    3617, 3623, 3631, 3637, 3643, 3659, 3671, 3673, 3677, 3691, 3697, 3701,
    3709, 3719, 3727, 3733, 3739, 3761, 3767, 3769, 3779, 3793, 3797, 3803,
    3821, 3823, 3833, 3847, 3851, 3853, 3863, 3877, 3881, 3889, 3907, 3911,
    3917, 3919, 3923, 3929, 3931, 3943, 3947, 3967, 3989, 4001, 4003, 4007,
    4013, 4019, 4021, 4027, 4049, 4051, 4057, 4073, 4079, 4091, 4093, 4099,
    4111, 4127, 4129, 4133, 4139, 4153, 4157, 4159, 4177, 4201, 4211, 4217,
    4219, 4229, 4231, 4241, 4243, 4253, 4259, 4261, 4271, 4273, 4283, 4289,
    4297, 4327, 4337, 4339, 4349, 4357, 4363, 4373, 4391, 4397, 4409, 4421,
    4423, 4441, 4447, 4451, 4457, 4463, 4481, 4483, 4493, 4507, 4513, 4517,
    4519, 4523, 4547, 4549, 4561, 4567, 4583, 4591, 4597, 4603, 4621, 4637,
    4639, 4643, 4649, 4651, 4657, 4663, 4673, 4679, 4691, 4703, 4721, 4723,
    4729, 4733, 4751, 4759, 4783, 4787, 4789, 4793, 4799, 4801, 4813, 4817,
    4831, 4861, 4871, 4877, 4889, 4903, 4909, 4919, 4931, 4933, 4937, 4943,
    4951, 4957, 4967, 4969, 4973, 4987, 4993, 4999, 
}; /* count=668 */

/* 固定底，避免每轮 RNG；覆盖常见确定性 MR 集合 */
static const uint32_t MR_BASES[] = { 2, 3, 5, 7, 11, 13, 23, 29, 31, 37, 41,
                                    43, 47, 53, 59, 61 };

/* OpenSSL / FIPS 量级：大素数少轮即可（误差约 2^-80） */
static int mr_rounds_for_bits(int bits, int requested)
{
    int need;

    if (bits >= 1300)
        need = 2;
    else if (bits >= 850)
        need = 3;
    else if (bits >= 650)
        need = 4;
    else if (bits >= 550)
        need = 5;
    else if (bits >= 450)
        need = 6;
    else if (bits >= 400)
        need = 7;
    else if (bits >= 350)
        need = 8;
    else if (bits >= 300)
        need = 9;
    else if (bits >= 250)
        need = 12;
    else if (bits >= 200)
        need = 15;
    else
        need = 27;
    if (requested > 0 && requested < need)
        return requested;
    return need;
}

int bn_is_prime(const Bn *n, int rounds, int *is_prime)
{
    Mont ctx;
    Bn nm1, d, a, x, xm, range;
    int s = 0;
    int i;
    int round;
    int bits;
    size_t k;
    int rc;

    *is_prime = 0;

    if (n->n == 0)
        return CryptoOK;
    if (n->n == 1) {
        if (n->limb[0] < 2)
            return CryptoOK;
        if (n->limb[0] == 2 || n->limb[0] == 3) {
            *is_prime = 1;
            return CryptoOK;
        }
    }
    if ((n->limb[0] & 1u) == 0)
        return CryptoOK;

    for (k = 0; k < CL_ARRAY_LEN(SMALL_PRIMES); k++) {
        uint32_t p = SMALL_PRIMES[k];
        uint32_t r = bn_mod_u32(n, p);

        if (r == 0) {
            Bn pc;

            bn_set_u32(&pc, p);
            *is_prime = (bn_cmp(n, &pc) == 0);
            return CryptoOK;
        }
    }

    bits = bn_bitlen(n);
    rounds = mr_rounds_for_bits(bits, rounds);

    bn_copy(&nm1, n);
    bn_sub_u32(&nm1, &nm1, 1);
    bn_copy(&d, &nm1);
    while (bn_get_bit(&d, 0) == 0) {
        int j;
        uint32_t carry = 0;

        for (j = d.n - 1; j >= 0; j--) {
            uint32_t next = d.limb[j] & 1u;

            d.limb[j] = (d.limb[j] >> 1) | (carry << 31);
            carry = next;
        }
        bn_trim(&d);
        s++;
    }

    rc = mont_init(&ctx, n);
    if (rc != CryptoOK)
        return rc;

    bn_copy(&range, n);
    bn_sub_u32(&range, &range, 3);

    for (round = 0; round < rounds; round++) {
        int composite = 1;

        if (round < (int)CL_ARRAY_LEN(MR_BASES)) {
            bn_set_u32(&a, MR_BASES[round]);
            if (bn_cmp(&a, n) >= 0)
                continue;
        } else {
            rc = bn_random_below(&a, &range);
            if (rc != CryptoOK)
                goto done;
            bn_add_u32(&a, &a, 2);
        }

        rc = bn_mod_exp_mont(&x, &a, &d, &ctx);
        if (rc != CryptoOK)
            goto done;

        if (bn_is_one(&x) || bn_cmp(&x, &nm1) == 0)
            continue;

        mont_to(&xm, &x, &ctx);
        for (i = 1; i < s; i++) {
            mont_sqr(&xm, &xm, &ctx);
            mont_from(&x, &xm, &ctx);
            if (bn_cmp(&x, &nm1) == 0) {
                composite = 0;
                break;
            }
        }
        if (composite) {
            rc = CryptoOK;
            goto done;
        }
    }

    *is_prime = 1;
    rc = CryptoOK;
done:
    cl_secure_zero(&ctx, sizeof(ctx));
    cl_secure_zero(&nm1, sizeof(nm1));
    cl_secure_zero(&d, sizeof(d));
    cl_secure_zero(&a, sizeof(a));
    cl_secure_zero(&x, sizeof(x));
    cl_secure_zero(&xm, sizeof(xm));
    cl_secure_zero(&range, sizeof(range));
    return rc;
}

int bn_random_prime(Bn *p, int bits, int rounds)
{
    uint32_t mods[CL_ARRAY_LEN(SMALL_PRIMES)];
    int rc;
    int attempts = 0;
    size_t i;

    if (bits < 16 || bits > BN_BITS - 1)
        return CryptoErrParam;

    rounds = mr_rounds_for_bits(bits, rounds);

    rc = bn_random_bits(p, bits, 1, 1);
    if (rc != CryptoOK)
        return rc;

    for (i = 0; i < CL_ARRAY_LEN(SMALL_PRIMES); i++)
        mods[i] = bn_mod_u32(p, SMALL_PRIMES[i]);

    for (;;) {
        int is_prime = 0;
        int sieve_hit = 0;

        for (i = 0; i < CL_ARRAY_LEN(SMALL_PRIMES); i++) {
            if (mods[i] == 0) {
                sieve_hit = 1;
                break;
            }
        }
        if (!sieve_hit) {
            rc = bn_is_prime(p, rounds, &is_prime);
            if (rc != CryptoOK)
                return rc;
            if (is_prime)
                return CryptoOK;
        }

        bn_add_u32(p, p, 2);
        for (i = 0; i < CL_ARRAY_LEN(SMALL_PRIMES); i++) {
            mods[i] += 2;
            if (mods[i] >= SMALL_PRIMES[i])
                mods[i] -= SMALL_PRIMES[i];
        }
        attempts++;
        if (bn_bitlen(p) != bits || attempts >= 100000) {
            rc = bn_random_bits(p, bits, 1, 1);
            if (rc != CryptoOK)
                return rc;
            for (i = 0; i < CL_ARRAY_LEN(SMALL_PRIMES); i++)
                mods[i] = bn_mod_u32(p, SMALL_PRIMES[i]);
            attempts = 0;
        }
    }
}
