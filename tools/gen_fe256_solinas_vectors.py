#!/usr/bin/env python3
"""生成 tests/test_fe256_solinas.c：P-256 / SM2 Solinas 域乘的边界向量。

向量覆盖 0、1、2、p-1、p-2、2^128 与 (p-1)·(p-1) 等会触发带符号进位
（含负进位）的用例；期望值由 Python 大整数精确取模计算。
"""

P256 = 2**256 - 2**224 + 2**192 + 2**96 - 1
SM2 = 2**256 - 2**224 - 2**96 + 2**64 - 1

MASK = (1 << 64) - 1

vecs = [
    (1, 1),
    (1, 2),
    (P256 - 1, P256 - 1),
    (P256 - 1, 2),
    (0, 5),
    (2**128, 2**128),
    (P256 - 2, 3),
]

sm2vecs = [
    (1, 1),
    (1, 2),
    (SM2 - 1, SM2 - 1),
    (SM2 - 1, 2),
    (0, 5),
    (2**128, 2**128),
    (SM2 - 2, 3),
]


def limbs(v):
    return ['0x%016xULL' % ((v >> (64 * i)) & MASK) for i in range(4)]


def arr_block(name, vals):
    rows = ',\n'.join('    { %s }' % ', '.join(limbs(v)) for v in vals)
    return 'static const uint64_t %s[NVEC][4] = {\n%s\n};' % (name, rows)


out = []
out.append('/* 由 tools/gen_fe256_solinas_vectors.py 生成，勿手改。 */')
out.append('#include "test_framework.h"')
out.append('#include "ecc/fe256_solinas.h"')
out.append('')
out.append('#if FE256_SOLINAS')
out.append('static const uint64_t MOD_P256[4] = {')
out.append('    0xFFFFFFFFFFFFFFFFULL, 0x00000000FFFFFFFFULL, 0x0ULL, 0xFFFFFFFF00000001ULL')
out.append('};')
out.append('static const uint64_t MOD_SM2[4] = {')
out.append('    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFF00000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFEFFFFFFFFULL')
out.append('};')
out.append('')
out.append('#define NVEC %d' % len(vecs))
out.append(arr_block('VA', [v[0] for v in vecs]))
out.append(arr_block('VB', [v[1] for v in vecs]))
out.append(arr_block('VR', [(v[0] * v[1]) % P256 for v in vecs]))
out.append(arr_block('VS', [v[0] for v in vecs]))
out.append(arr_block('VR_SQR', [(v[0] * v[0]) % P256 for v in vecs]))
out.append('')
out.append('TEST(fe256_solinas, mul_vectors)')
out.append('{')
out.append('    uint64_t r[4];')
out.append('    int i;')
out.append('    for (i = 0; i < NVEC; i++) {')
out.append('        fe_solinas_mul(r, VA[i], VB[i], MOD_P256, 0);')
out.append('        CHECK(r[0] == VR[i][0] && r[1] == VR[i][1] &&')
out.append('              r[2] == VR[i][2] && r[3] == VR[i][3]);')
out.append('    }')
out.append('}')
out.append('')
out.append('TEST(fe256_solinas, sqr_vectors)')
out.append('{')
out.append('    uint64_t r[4];')
out.append('    int i;')
out.append('    for (i = 0; i < NVEC; i++) {')
out.append('        fe_solinas_sqr(r, VS[i], MOD_P256, 0);')
out.append('        CHECK(r[0] == VR_SQR[i][0] && r[1] == VR_SQR[i][1] &&')
out.append('              r[2] == VR_SQR[i][2] && r[3] == VR_SQR[i][3]);')
out.append('    }')
out.append('}')
out.append('')
out.append(arr_block('VA2', [v[0] for v in sm2vecs]))
out.append(arr_block('VB2', [v[1] for v in sm2vecs]))
out.append(arr_block('VR2', [(v[0] * v[1]) % SM2 for v in sm2vecs]))
out.append(arr_block('VS2', [v[0] for v in sm2vecs]))
out.append(arr_block('VR2_SQR', [(v[0] * v[0]) % SM2 for v in sm2vecs]))
out.append('TEST(fe256_solinas, mul_vectors_sm2)')
out.append('{')
out.append('    uint64_t r[4];')
out.append('    int i;')
out.append('    for (i = 0; i < NVEC; i++) {')
out.append('        fe_solinas_mul(r, VA2[i], VB2[i], MOD_SM2, 1);')
out.append('        CHECK(r[0] == VR2[i][0] && r[1] == VR2[i][1] &&')
out.append('              r[2] == VR2[i][2] && r[3] == VR2[i][3]);')
out.append('    }')
out.append('}')
out.append('TEST(fe256_solinas, sqr_vectors_sm2)')
out.append('{')
out.append('    uint64_t r[4];')
out.append('    int i;')
out.append('    for (i = 0; i < NVEC; i++) {')
out.append('        fe_solinas_sqr(r, VS2[i], MOD_SM2, 1);')
out.append('        CHECK(r[0] == VR2_SQR[i][0] && r[1] == VR2_SQR[i][1] &&')
out.append('              r[2] == VR2_SQR[i][2] && r[3] == VR2_SQR[i][3]);')
out.append('    }')
out.append('}')
out.append('#endif')
src = '\n'.join(out) + '\n'
open('tests/test_fe256_solinas.c', 'w', encoding='utf-8').write(src)
print('written')
