#!/usr/bin/env python3
"""生成 SM4 NEON S 盒仿射表（src/symmetric/sm4_affine.inc）。

关系：
    SM4_S(x) = A2( AES_S( A1(x) ) )   (逐字节，A1/A2 为 GF(2) 仿射)
且 vaeseq_u8 内含 ShiftRows，故 S 盒前做一次逆 ShiftRows（unshift 表），
使 vaeseq 的 SubBytes 输出恢复到原始字节位置。

运行：python tools/gen_sm4_affine.py
"""
import re
import random
from pathlib import Path

# sm4ni.c 给出的 nibble 仿射表
M1_LO = [0x01, 0x07, 0x72, 0x74, 0xE4, 0xE2, 0x97, 0x91,
         0x57, 0x51, 0x24, 0x22, 0xB2, 0xB4, 0xC1, 0xC7]
M1_HI = [0x00, 0xA2, 0x49, 0xEB, 0x09, 0xAB, 0x40, 0xE2,
         0x12, 0xB0, 0x5B, 0xF9, 0x1B, 0xB9, 0x52, 0xF0]
M2_LO = [0x34, 0x08, 0x9D, 0xA1, 0xCE, 0xF2, 0x67, 0x5B,
         0x82, 0xBE, 0x2B, 0x17, 0x78, 0x44, 0xD1, 0xED]
M2_HI = [0x00, 0xDC, 0xAF, 0x73, 0xDD, 0x01, 0x72, 0xAE,
         0xBF, 0x63, 0x10, 0xCC, 0x62, 0xBE, 0xCD, 0x11]


def load_sm4_sbox():
    s = Path(__file__).resolve().parents[1].joinpath(
        'src', 'symmetric', 'sm4.c').read_text(encoding='utf-8', errors='replace')
    m = re.search(r'SM4_SBOX\[256\] = \{(.*?)\};', s, re.S)
    return [int(v, 16) for v in re.findall(r'0x([0-9a-fA-F]{2})', m.group(1))]


def aes_sbox():
    def gmul(a, b):
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi:
                a ^= 0x1B
            b >>= 1
        return p

    def inv(x):
        if x == 0:
            return 0
        for y in range(1, 256):
            if gmul(x, y) == 1:
                return y

    s = []
    for x in range(256):
        b = inv(x)
        r1 = ((b << 1) | (b >> 7)) & 0xFF
        r2 = ((b << 2) | (b >> 6)) & 0xFF
        r3 = ((b << 3) | (b >> 5)) & 0xFF
        r4 = ((b << 4) | (b >> 4)) & 0xFF
        b ^= r1 ^ r2 ^ r3 ^ r4
        b ^= 0x63
        s.append(b)
    return s


def a1(x):
    return M1_LO[x & 15] ^ M1_HI[(x >> 4) & 15]


def a2(y):
    return M2_LO[y & 15] ^ M2_HI[(y >> 4) & 15]


def check_affine(SM4):
    AES = aes_sbox()
    for x in range(256):
        assert a2(AES[a1(x)]) == SM4[x], hex(x)
    print('OK: A2(AES_S(A1(x))) == SM4_S(x)  (256/256)')


def unshift_idx():
    """vqtbl 用：vv[src(k)] = u[k]，src(k) = 4*((c+r)%4)+r, k = 4*c+r."""
    idx = [0] * 16
    for k in range(16):
        r, c = k % 4, k // 4
        src = 4 * ((c + r) % 4) + r
        idx[src] = k
    return idx


def check_pipeline(SM4, un):
    random.seed(1)
    for _ in range(200):
        V = [random.randrange(256) for _ in range(16)]
        u = [a1(v) for v in V]
        vv = [0] * 16
        for k in range(16):
            r, c = k % 4, k // 4
            src = 4 * ((c + r) % 4) + r
            vv[src] = u[k]
        for k in range(16):
            r, c = k % 4, k // 4
            src = 4 * ((c + r) % 4) + r
            assert vv[src] == u[k]
        AES = aes_sbox()
        for k in range(16):
            assert a2(AES[u[k]]) == SM4[V[k]], (k, hex(a2(AES[u[k]])), hex(SM4[V[k]]))
    print('OK: NEON pipeline (A1 -> unshift -> vaeseq SubBytes -> A2) == SM4_S (200 random 16B)')


def fmt(name, vals, per=8):
    rows = []
    for i in range(0, len(vals), per):
        rows.append('    ' + ', '.join('0x%02x' % v for v in vals[i:i + per]))
    return 'static const uint8_t %s[%d] = {\n%s\n};' % (name, len(vals), ',\n'.join(rows))


def main():
    SM4 = load_sm4_sbox()
    assert len(SM4) == 256
    check_affine(SM4)
    un = unshift_idx()
    check_pipeline(SM4, un)
    ain = [a1(x) for x in range(256)]
    aout = [a2(y) for y in range(256)]
    AES = aes_sbox()
    for x in range(256):
        assert aout[AES[ain[x]]] == SM4[x], hex(x)
    out = ['/* 由 tools/gen_sm4_affine.py 生成，勿手改 */',
           '/* SM4 S 盒 = A2 o AES_S o A1；unshift 抵消 vaeseq 的 ShiftRows */',
           fmt('sm4_m1_lo', M1_LO), fmt('sm4_m1_hi', M1_HI),
           fmt('sm4_m2_lo', M2_LO), fmt('sm4_m2_hi', M2_HI),
           fmt('sm4_unshift', un)]
    path = Path(__file__).resolve().parents[1] / 'src' / 'symmetric' / 'sm4_affine.inc'
    path.write_text('\n'.join(out) + '\n', encoding='utf-8', newline='\n')
    print('wrote %s' % path)


if __name__ == '__main__':
    main()
