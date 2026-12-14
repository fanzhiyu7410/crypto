"""生成 fe256_solinas.h 的展开折叠代码，并重写该头文件。

P256_ROWS[i] / SM2_ROWS[i]：乘积字 8+i 到低 8 个 32 位槽的 (slot, coef) 列表。
"""
P256_ROWS = [
    [(0, 1), (3, -1), (6, -1), (7, 1)],
    [(0, 1), (1, 1), (3, -1), (4, -1), (6, -1)],
    [(1, 1), (2, 1), (4, -1), (5, -1), (7, -1)],
    [(0, -1), (2, 1), (3, 2), (5, -1), (7, -1)],
    [(0, -1), (1, -1), (3, 2), (4, 2), (7, -1)],
    [(0, -1), (1, -1), (2, -1), (3, 1), (4, 2), (5, 2), (6, 1), (7, -1)],
    [(0, -1), (1, -1), (2, -1), (4, 1), (5, 2), (6, 3)],
    [(1, -1), (2, -1), (3, -1), (5, 1), (6, 2), (7, 3)],
]
SM2_ROWS = [
    [(0, 1), (2, -1), (3, 1), (7, 1)],
    [(0, 1), (1, 1), (2, -1), (4, 1), (7, 1)],
    [(0, 1), (1, 1), (5, 1), (7, 1)],
    [(0, 1), (1, 1), (3, 1), (6, 1), (7, 1)],
    [(0, 1), (1, 1), (3, 1), (4, 1), (7, 2)],
    [(0, 2), (1, 1), (2, -1), (3, 2), (4, 1), (5, 1), (7, 2)],
    [(0, 2), (1, 2), (2, -1), (3, 1), (4, 2), (5, 1), (6, 1), (7, 2)],
    [(0, 2), (1, 2), (3, 1), (4, 1), (5, 2), (6, 1), (7, 3)],
]


def verify(rows, P):
    import random
    random.seed(1234)
    for _ in range(500):
        z = [random.getrandbits(64) for _ in range(8)]
        acc = [0] * 8
        for s in range(8):
            acc[s] += (z[s // 2] >> (32 * (s % 2))) & 0xFFFFFFFF
        for i in range(8, 16):
            w = (z[i // 2] >> (32 * (i % 2))) & 0xFFFFFFFF
            for sl, c in rows[i - 8]:
                acc[sl] += c * w
        total = sum(a << (32 * s) for s, a in enumerate(acc))
        zval = sum(zi << (64 * i) for i, zi in enumerate(z))
        assert (total - zval) % P == 0, 'row mismatch'


def slot_terms(rows, s):
    return [(i + 8, c) for i, row in enumerate(rows) for (sl, c) in row if sl == s]


def term_txt(c, w):
    if c == 1:
        return '+ ' + w
    if c == -1:
        return '- ' + w
    return ('+' if c > 0 else '-') + ' %d * %s' % ( abs(c), w)


def fold_lines(rows):
    lines = []
    for s in range(8):
        terms = [term_txt(c, 'w%d' % i) for i, c in slot_terms(rows, s)]
        lines.append('        acc[%d] += %s;' % (s, ' '.join(terms)))
    return lines


P256 = 2**256 - 2**224 + 2**192 + 2**96 - 1
SM2 = 2**256 - 2**224 - 2**96 + 2**64 - 1
verify(P256_ROWS, P256)
verify(SM2_ROWS, SM2)

head = (
    "    int64_t acc[8] = {0, 0, 0, 0, 0, 0, 0, 0};\n"
    "    int64_t carry = 0;\n"
    "    uint64_t V[4] = {0, 0, 0, 0};\n"
    "    uint64_t u[5] = {0, 0, 0, 0, 0}; /* u = V + carry*c0, 320-bit */\n"
    "    int64_t w8, w9, w10, w11, w12, w13, w14, w15;\n"
    "    int i;\n"
    "\n"
    "    /* low 256 bits pass through; high 256 bits folded by unrolled recipe */\n"
    "    for (i = 0; i < 8; i++)\n"
    "        acc[i] += (int64_t)(uint32_t)(z[i >> 1] >> ((i & 1) << 5));\n"
    "\n"
)
for i in range(8, 16):
    head += "    w%d = (int64_t)(uint32_t)(z[%d]%s);\n" % (i, i // 2, ' >> 32' if i % 2 else '')
head += "\n"
mid = "    if (is_sm2) {\n"
mid += ''.join(l + '\n' for l in fold_lines(SM2_ROWS))
mid += "    } else {\n"
mid += ''.join(l + '\n' for l in fold_lines(P256_ROWS))
mid += "    }\n"

src = open('src/ecc/fe256_solinas.h', encoding='utf-8').read()

import re
m = re.search(r'/\* 每个高 32 位字.*?static const FeSolPair FE_SOL_SM2\[8\]\[9\] = \{.*?\n\};\n', src, re.S)
if m:
    src = src[:m.start()] + src[m.end():]

old_pairs = "    const FeSolPair (*pairs)[9] = is_sm2 ? FE_SOL_SM2 : FE_SOL_P256;\n"
if old_pairs in src:
    src = src.replace(old_pairs, "")

start = src.index("    int64_t acc[8] = {0, 0, 0, 0, 0, 0, 0, 0};")
end = src.index("\n\n    /* 带符号进位传播")
src = src[:start] + head + mid + src[end:]

open('src/ecc/fe256_solinas.h', 'w', encoding='utf-8').write(src)
print('rewritten')
