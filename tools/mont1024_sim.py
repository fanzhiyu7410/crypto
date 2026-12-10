#!/usr/bin/env python3
"""逐步对比 C CIOS 与候选 ASM 进位语义。"""
from __future__ import annotations


def mulx(a: int, b: int) -> tuple[int, int]:
    p = (a & MASK) * (b & MASK)
    return p & MASK, p >> 64


MASK = (1 << 64) - 1


def c_cios(a, b, m, n0, n=16):
    t = [0] * (n + 2)
    trace = []
    for i in range(n):
        bi = b[i]
        c = 0
        for j in range(n):
            s = t[j] + a[j] * bi + c
            t[j] = s & MASK
            c = s >> 64
        s = t[n] + c
        t[n] = s & MASK
        t[n + 1] = s >> 64
        u = (t[0] * n0) & MASK
        s = t[0] + u * m[0]
        c = s >> 64
        for j in range(1, n):
            s = t[j] + u * m[j] + c
            t[j - 1] = s & MASK
            c = s >> 64
        s = t[n] + c
        t[n - 1] = s & MASK
        t[n] = t[n + 1] + (s >> 64)
        t[n + 1] = 0
        trace.append((i, t[:], u))
    # cond sub
    ge = t[n] != 0
    if not ge:
        for k in range(n - 1, -1, -1):
            if t[k] != m[k]:
                ge = t[k] > m[k]
                break
        else:
            ge = True
    if ge:
        borrow = 0
        r = []
        for k in range(n):
            v = t[k] - m[k] - borrow
            r.append(v & MASK)
            borrow = 1 if v < 0 else 0
        return r, trace
    return t[:n], trace


def asm_style_add(t_j: int, lo: int, hi: int, c: int) -> tuple[int, int]:
    """先前失败的 ASM 变体：分步 add。"""
    # variant A: t+c then +lo then +hi<<64
    r9 = t_j
    r10 = 0
    s = r9 + c
    r9, cy = s & MASK, s >> 64
    r10 += cy
    s = r9 + lo
    r9, cy = s & MASK, s >> 64
    r10 += cy
    s = r10 + hi
    r10, cy = s & MASK, s >> 64  # cy discarded
    return r9, r10


def asm_cios_A(a, b, m, n0, n=16):
    t = [0] * (n + 2)
    for i in range(n):
        bi = b[i]
        c = 0
        for j in range(n):
            lo, hi = mulx(a[j], bi)
            t[j], c = asm_style_add(t[j], lo, hi, c)
        s = t[n] + c
        t[n] = s & MASK
        t[n + 1] = s >> 64
        u = (t[0] * n0) & MASK
        lo, hi = mulx(m[0], u)
        # discard low of t[0]+u*m[0]
        r9 = t[0]
        r10 = 0
        s = r9 + lo
        r9, cy = s & MASK, s >> 64
        r10 += cy
        s = r10 + hi
        c = s & MASK
        for j in range(1, n):
            lo, hi = mulx(m[j], u)
            t[j - 1], c = asm_style_add(t[j], lo, hi, c)
        s = t[n] + c
        t[n - 1] = s & MASK
        hi = s >> 64
        t[n] = t[n + 1] + hi
        t[n + 1] = 0
    # same cond sub as C
    ge = t[n] != 0
    if not ge:
        for k in range(n - 1, -1, -1):
            if t[k] != m[k]:
                ge = t[k] > m[k]
                break
        else:
            ge = True
    if ge:
        borrow = 0
        r = []
        for k in range(n):
            v = t[k] - m[k] - borrow
            r.append(v & MASK)
            borrow = 1 if v < 0 else 0
        return r
    return t[:n]


def adx_style(a, b, m, n0, n=16):
    """模拟 256 ASM 的 adcx/adox 列累加（内存版）。"""
    t = [0] * (n + 2)
    for i in range(n):
        bi = b[i]
        # clear CF/OF conceptually: use separate carries
        cf = 0
        of = 0
        for j in range(n):
            lo, hi = mulx(a[j], bi)
            # adcx lo -> t[j]
            s = t[j] + lo + cf
            t[j] = s & MASK
            cf = s >> 64
            # adox hi -> t[j+1]
            s = t[j + 1] + hi + of
            t[j + 1] = s & MASK
            of = s >> 64
        # absorb: adcx 0 -> t[n], adox 0 -> of_reg, adc merge into t[n]
        s = t[n] + cf
        t[n] = s & MASK
        cf = s >> 64
        # of into temp then adc
        s = t[n] + of + cf  # merge like adcx zero; adox to r15; adc
        # 256 does: adcx r15,t[n]; adox r15,r15; adc r15,t[n]
        # after loop CF and OF may be set
        # Re-do absorb matching 256 exactly:
        # After loop, CF=cf, OF=of from last adox
        # adcx 0, t[n] → t[n]+=cf, new_cf
        # adox 0, r15(0) → r15=of
        # adc r15, t[n] → t[n]+=of+new_cf
        pass

    # Reimplement outer more carefully matching 256
    t = [0] * (n + 2)
    for i in range(n):
        bi = b[i]
        cf = 0
        of = 0
        for j in range(n):
            lo, hi = mulx(a[j], bi)
            s = t[j] + lo + cf
            t[j] = s & MASK
            cf = s >> 64
            s = t[j + 1] + hi + of
            t[j + 1] = s & MASK
            of = s >> 64
        # absorb CF/OF into t[n]
        s = t[n] + cf
        t[n] = s & MASK
        cf2 = s >> 64
        s = t[n] + of + cf2
        t[n] = s & MASK
        t[n + 1] = s >> 64  # 256 only has t4; extra?

        u = (t[0] * n0) & MASK
        cf = 0
        of = 0
        for j in range(n):
            lo, hi = mulx(m[j], u)
            s = t[j] + lo + cf
            t[j] = s & MASK
            cf = s >> 64
            s = t[j + 1] + hi + of
            t[j + 1] = s & MASK
            of = s >> 64
        s = t[n] + cf
        t[n] = s & MASK
        cf2 = s >> 64
        # shift: discard t[0], new top = of + cf2
        for j in range(n):
            t[j] = t[j + 1]
        t[n] = of + cf2
        t[n + 1] = 0

    ge = t[n] != 0
    if not ge:
        for k in range(n - 1, -1, -1):
            if t[k] != m[k]:
                ge = t[k] > m[k]
                break
        else:
            ge = True
    if ge:
        borrow = 0
        r = []
        for k in range(n):
            v = t[k] - m[k] - borrow
            r.append(v & MASK)
            borrow = 1 if v < 0 else 0
        return r
    return t[:n]


def n0_of(m0: int) -> int:
    x = m0 & MASK
    for _ in range(5):
        x = (x * ((2 - m0 * x) & MASK)) & MASK
    return (-x) & MASK


def main() -> None:
    seed = 0x123456789ABCDEF0
    a, b, m = [], [], []
    for i in range(16):
        seed = (seed * 6364136223846793005 + 1) & MASK
        m.append(seed)
        seed = (seed * 6364136223846793005 + 1) & MASK
        a.append(seed)
        seed = (seed * 6364136223846793005 + 1) & MASK
        b.append(seed)
    m[0] |= 1
    n0 = n0_of(m[0])

    rc, _ = c_cios(a, b, m, n0)
    ra = asm_cios_A(a, b, m, n0)
    rx = adx_style(a, b, m, n0)
    print("C vs ASM_A", rc == ra)
    print("C vs ADX ", rc == rx)
    if rc != ra:
        for i in range(16):
            if rc[i] != ra[i]:
                print(f" A[{i}] c={rc[i]:016x} a={ra[i]:016x}")
                break
    if rc != rx:
        for i in range(16):
            if rc[i] != rx[i]:
                print(f" X[{i}] c={rc[i]:016x} x={rx[i]:016x}")
                break
    else:
        print("ADX-style matches C — use this for ASM")


if __name__ == "__main__":
    main()
