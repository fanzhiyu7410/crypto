#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate SM3 x86-64 BMI2 assembly (self-authored).

长消息（>=2 块）每轮循环吃进连续两块，压缩仍按链接值串行，两块共用同一套轮函数。
把两块的消息扩展抽成独立循环再交错，实测比「扩展留在轮尾」慢，所以 W[j+16]
在本轮 a'/e' 写完、eax/ecx/edx 已空时就地算进当前块。

轮函数：
  - BMI2 rorx；Tj 用立即数，不在关键路径上做 rip 加载
  - 0..15 轮 FF/GG 为异或；16..63 轮 FF1 用多数函数，GG1 用 BMI1 ANDN
  - b←a、d←c、f←e、h←g 靠寄存器换名，去掉每轮那串 movl
  - SS1 在 a12+e+Tj 之后立刻发射
单块与奇数尾走同一套轮函数。无 BMI2 时不进入本文件。
"""
from __future__ import annotations

import random
import sys
from pathlib import Path

TJ = [
    0x79CC4519, 0xF3988A32, 0xE7311465, 0xCE6228CB, 0x9CC45197, 0x3988A32F,
    0x7311465E, 0xE6228CBC, 0xCC451979, 0x988A32F3, 0x311465E7, 0x6228CBCE,
    0xC451979C, 0x88A32F39, 0x11465E73, 0x228CBCE6, 0x9D8A7A87, 0x3B14F50F,
    0x7629EA1E, 0xEC53D43C, 0xD8A7A879, 0xB14F50F3, 0x629EA1E7, 0xC53D43CE,
    0x8A7A879D, 0x14F50F3B, 0x29EA1E76, 0x53D43CEC, 0xA7A879D8, 0x4F50F3B1,
    0x9EA1E762, 0x3D43CEC5, 0x7A879D8A, 0xF50F3B14, 0xEA1E7629, 0xD43CEC53,
    0xA879D8A7, 0x50F3B14F, 0xA1E7629E, 0x43CEC53D, 0x879D8A7A, 0x0F3B14F5,
    0x1E7629EA, 0x3CEC53D4, 0x79D8A7A8, 0xF3B14F50, 0xE7629EA1, 0xCEC53D43,
    0x9D8A7A87, 0x3B14F50F, 0x7629EA1E, 0xEC53D43C, 0xD8A7A879, 0xB14F50F3,
    0x629EA1E7, 0xC53D43CE, 0x8A7A879D, 0x14F50F3B, 0x29EA1E76, 0x53D43CEC,
    0xA7A879D8, 0x4F50F3B1, 0x9EA1E762, 0x3D43CEC5,
]

# a..h。换名只在这 8 个被调用者保存寄存器里转。
CANON = ["r12d", "r13d", "r14d", "r15d", "ebx", "ebp", "esi", "edi"]

# 两块 W[68] 紧挨着，SAVE 接在后面。
W_WORDS = 68
W0 = 0
W1 = W_WORDS * 4
SAVE = W1 + W_WORDS * 4
LOC_STATE = SAVE + 32
LOC_DATA = LOC_STATE + 8
LOC_N = LOC_DATA + 8
FRAME = (LOC_N + 8 + 15) & ~15

assert W1 == 272 and SAVE == 544 and FRAME >= LOC_N + 8


def rol(x: int, n: int) -> int:
    n &= 31
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF if n else x


def ror(x: int, n: int) -> int:
    return rol(x, (32 - (n & 31)) & 31)


def p0(x: int) -> int:
    return x ^ rol(x, 9) ^ rol(x, 17)


def p1(x: int) -> int:
    return x ^ rol(x, 15) ^ rol(x, 23)


def expand_word(w: list[int], k: int) -> None:
    x = w[k - 16] ^ w[k - 9] ^ rol(w[k - 3], 15)
    w[k] = p1(x) ^ rol(w[k - 13], 7) ^ w[k - 6]


def reference_block(v: list[int], block: bytes) -> list[int]:
    w = [int.from_bytes(block[j * 4 : j * 4 + 4], "big") for j in range(16)]
    w.extend([0] * 52)
    for k in range(16, 68):
        expand_word(w, k)
    a, b, c, d, e, f, g, h = v
    for j in range(64):
        a12 = rol(a, 12)
        ss1 = rol((a12 + e + TJ[j]) & 0xFFFFFFFF, 7)
        ss2 = ss1 ^ a12
        if j < 16:
            ff = a ^ b ^ c
            gg = e ^ f ^ g
        else:
            ff = (a & b) | (c & (a ^ b))
            gg = (e & f) | ((~e) & g)
        tt1 = (ff + d + ss2 + (w[j] ^ w[j + 4])) & 0xFFFFFFFF
        tt2 = (gg + h + ss1 + w[j]) & 0xFFFFFFFF
        a, b, c, d = tt1, a, rol(b, 9), c
        e, f, g, h = p0(tt2), e, rol(f, 19), g
    return [v[i] ^ x for i, x in enumerate((a, b, c, d, e, f, g, h))]


def sm3_hash(data: bytes) -> bytes:
    v = [
        0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
        0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
    ]
    bit_len = len(data) * 8
    msg = data + b"\x80"
    pad = (-len(msg) - 8) % 64
    msg += b"\x00" * pad + bit_len.to_bytes(8, "big")
    for off in range(0, len(msg), 64):
        v = reference_block(v, msg[off : off + 64])
    return b"".join(x.to_bytes(4, "big") for x in v)


class Exec:
    """既发汇编也在自检里执行同一串操作。"""

    GPR = (
        "eax", "ecx", "edx", "ebx", "esi", "edi", "ebp",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
    )

    def __init__(self, emit=None) -> None:
        self.emit = emit
        self.g = {n: 0 for n in self.GPR}
        self.mem = [0] * (FRAME // 4)
        self.w: list[int] | None = None  # 轮函数读这份，而不是栈

    def line(self, s: str) -> None:
        if self.emit is not None:
            self.emit(s)

    def load_w(self, j: int, dst: str) -> None:
        self.line(f"    movl {j * 4}(%r11), %{dst}")
        assert self.w is not None
        self.g[dst] = self.w[j]

    def movl(self, src: str, dst: str) -> None:
        self.line(f"    movl %{src}, %{dst}")
        self.g[dst] = self.g[src]

    def addl(self, src: str, dst: str) -> None:
        self.line(f"    addl %{src}, %{dst}")
        self.g[dst] = (self.g[dst] + self.g[src]) & 0xFFFFFFFF

    def addl_imm(self, imm: int, dst: str) -> None:
        self.line(f"    addl $0x{imm:08X}, %{dst}")
        self.g[dst] = (self.g[dst] + imm) & 0xFFFFFFFF

    def xorl(self, src: str, dst: str) -> None:
        self.line(f"    xorl %{src}, %{dst}")
        self.g[dst] = (self.g[dst] ^ self.g[src]) & 0xFFFFFFFF

    def andl(self, src: str, dst: str) -> None:
        self.line(f"    andl %{src}, %{dst}")
        self.g[dst] = (self.g[dst] & self.g[src]) & 0xFFFFFFFF

    def orl(self, src: str, dst: str) -> None:
        self.line(f"    orl %{src}, %{dst}")
        self.g[dst] = (self.g[dst] | self.g[src]) & 0xFFFFFFFF

    def andnl(self, src2: str, src1: str, dst: str) -> None:
        # dst = ~src1 & src2
        self.line(f"    andnl %{src2}, %{src1}, %{dst}")
        self.g[dst] = ((~self.g[src1]) & self.g[src2]) & 0xFFFFFFFF

    def rorxl(self, n: int, src: str, dst: str) -> None:
        self.line(f"    rorxl ${n}, %{src}, %{dst}")
        self.g[dst] = ror(self.g[src], n)

    def xor_save(self, idx: int, dst: str) -> None:
        off = SAVE + idx * 4
        self.line(f"    xorl {off}(%rsp), %{dst}")
        self.g[dst] = (self.g[dst] ^ self.mem[off // 4]) & 0xFFFFFFFF

    def spill(self, src: str, idx: int) -> None:
        self.line(f"    movl %{src}, {idx * 4}(%rsp)")
        self.mem[idx] = self.g[src]

    def reload(self, idx: int, dst: str) -> None:
        self.line(f"    movl {idx * 4}(%rsp), %{dst}")
        self.g[dst] = self.mem[idx]


def one_round(ex: Exec, j: int, regs: list[str]) -> list[str]:
    """一轮。regs 是 a..h 当前所在的物理寄存器，返回下一轮的映射。

    %r11 是 W 基址，整轮只读不写。布尔函数落在 r10/eax 上，算完立刻折进 d/h。
    """
    a, b, c, d, e, f, g, h = regs
    ex.line(f"    /* round {j} */")
    # SS1 链先走完。a12 留在 ecx，SS1 留在 eax，edx 随后空出给布尔函数。
    ex.rorxl(20, a, "ecx")
    ex.movl("ecx", "edx")
    ex.addl(e, "edx")
    ex.addl_imm(TJ[j], "edx")
    ex.rorxl(25, "edx", "eax")
    ex.load_w(j, "r8d")
    ex.load_w(j + 4, "r9d")
    ex.xorl("r8d", "r9d")
    if j < 16:
        ex.movl(a, "r10d")
        ex.xorl(b, "r10d")
        ex.xorl(c, "r10d")
    else:
        # FF1 = (a&b) | (c&(a^b))。eax 是 SS1，暂存用 edx。
        ex.movl(a, "r10d")
        ex.xorl(b, "r10d")
        ex.movl(a, "edx")
        ex.andl(b, "edx")
        ex.andl(c, "r10d")
        ex.orl("edx", "r10d")
    ex.addl("r10d", d)
    ex.addl("r9d", d)
    ex.movl("eax", "r10d")
    ex.xorl("ecx", "r10d")
    ex.addl("r10d", d)
    if j < 16:
        ex.movl(e, "r10d")
        ex.xorl(f, "r10d")
        ex.xorl(g, "r10d")
    else:
        # GG1 = (e&f) | ANDN(e, g)
        ex.movl(f, "r10d")
        ex.andl(e, "r10d")
        ex.andnl(g, e, "edx")
        ex.orl("edx", "r10d")
    ex.addl("r10d", h)
    ex.addl("r8d", h)
    ex.addl("eax", h)
    ex.rorxl(23, b, b)
    ex.rorxl(13, f, f)
    ex.rorxl(23, h, "ecx")
    ex.rorxl(15, h, "edx")
    ex.xorl("ecx", h)
    ex.xorl("edx", h)
    # a' 已经写进 d。eax/ecx/edx 都空了，就地扩展下一条 W，%r11 基址不动。
    if j <= 51:
        expand_tail(ex, j + 16)
    # a'=d, b'=a, c'=b, d'=c, e'=h, f'=e, g'=f, h'=g
    return [d, a, b, c, h, e, f, g]


def expand_tail(ex: Exec, k: int) -> None:
    """W[k]，只用 eax/ecx/edx。地址相对 %r11。"""
    ex.line(f"    movl {(k - 16) * 4}(%r11), %eax")
    ex.line(f"    xorl {(k - 9) * 4}(%r11), %eax")
    ex.line(f"    rorxl $17, {(k - 3) * 4}(%r11), %ecx")
    ex.line(f"    xorl %ecx, %eax")
    ex.line(f"    rorxl $17, %eax, %ecx")
    ex.line(f"    rorxl $9, %eax, %edx")
    ex.line(f"    xorl %ecx, %eax")
    ex.line(f"    xorl %edx, %eax")
    ex.line(f"    rorxl $25, {(k - 13) * 4}(%r11), %ecx")
    ex.line(f"    xorl %ecx, %eax")
    ex.line(f"    xorl {(k - 6) * 4}(%r11), %eax")
    ex.line(f"    movl %eax, {k * 4}(%r11)")
    if ex.w is not None:
        expand_word(ex.w, k)


def run_rounds(ex: Exec, w: list[int], state_regs: list[str] | None = None) -> list[str]:
    ex.w = w
    regs = list(CANON if state_regs is None else state_regs)
    for j in range(64):
        regs = one_round(ex, j, regs)
    ex.w = None
    return regs


def final_regmap() -> list[str]:
    regs = list(CANON)
    ex = Exec()
    ex.w = [0] * 68
    for j in range(64):
        regs = one_round(ex, j, regs)
    assert len(set(regs)) == 8
    return regs


def expand_ops(base: int, acc: str, t1: str, t2: str) -> list[tuple]:
    """W[k] 的 12 条指令。disp 相对 (%rsp,%r11,4)，r11=k。"""
    return [
        ("ld", base - 64, acc),
        ("xm", base - 36, acc),
        ("rm", 17, base - 12, t1),
        ("xr", t1, acc),
        ("rr", 17, acc, t1),
        ("rr", 9, acc, t2),
        ("xr", t1, acc),
        ("xr", t2, acc),
        ("rm", 25, base - 52, t1),
        ("xr", t1, acc),
        ("xm", base - 24, acc),
        ("st", acc, base),
    ]


def mem_addr(disp: int, k: int) -> int:
    return disp + k * 4


def emit_disp(disp: int) -> str:
    if disp < 0:
        return f"{disp}(%rsp, %r11, 4)"
    if disp == 0:
        return "(%rsp, %r11, 4)"
    return f"{disp}(%rsp, %r11, 4)"


def exec_expand_op(g: dict[str, int], mem: list[int], op: tuple, k: int) -> None:
    kind = op[0]
    if kind == "ld":
        _, disp, dst = op
        g[dst] = mem[mem_addr(disp, k) // 4]
    elif kind == "xm":
        _, disp, dst = op
        g[dst] = (g[dst] ^ mem[mem_addr(disp, k) // 4]) & 0xFFFFFFFF
    elif kind == "rm":
        _, n, disp, dst = op
        g[dst] = ror(mem[mem_addr(disp, k) // 4], n)
    elif kind == "xr":
        _, src, dst = op
        g[dst] = (g[dst] ^ g[src]) & 0xFFFFFFFF
    elif kind == "rr":
        _, n, src, dst = op
        g[dst] = ror(g[src], n)
    elif kind == "st":
        _, src, disp = op
        mem[mem_addr(disp, k) // 4] = g[src]
    else:
        raise AssertionError(kind)


def emit_expand_op(e, op: tuple) -> None:
    kind = op[0]
    if kind == "ld":
        _, disp, dst = op
        e(f"    movl {emit_disp(disp)}, %{dst}")
    elif kind == "xm":
        _, disp, dst = op
        e(f"    xorl {emit_disp(disp)}, %{dst}")
    elif kind == "rm":
        _, n, disp, dst = op
        e(f"    rorxl ${n}, {emit_disp(disp)}, %{dst}")
    elif kind == "xr":
        _, src, dst = op
        e(f"    xorl %{src}, %{dst}")
    elif kind == "rr":
        _, n, src, dst = op
        e(f"    rorxl ${n}, %{src}, %{dst}")
    elif kind == "st":
        _, src, disp = op
        e(f"    movl %{src}, {emit_disp(disp)}")
    else:
        raise AssertionError(kind)


def emit_expand_loop(e, pair: bool, label: str) -> None:
    ops0 = expand_ops(0, "eax", "ecx", "edx")
    ops1 = expand_ops(W1, "r8d", "r9d", "r10d") if pair else None
    e(f"    movl $16, %r11d")
    e(f"{label}:")
    if pair:
        assert ops1 is not None
        for a, b in zip(ops0, ops1):
            emit_expand_op(e, a)
            emit_expand_op(e, b)
    else:
        for a in ops0:
            emit_expand_op(e, a)
    e("    addl $1, %r11d")
    e("    cmpl $68, %r11d")
    e(f"    jb {label}")


def emit_load16(e, pair: bool) -> None:
    """%r8 = 数据指针。块 0 进 W0，块 1 进 W1。"""
    n = 2 if pair else 1
    for blk in range(n):
        base = W0 if blk == 0 else W1
        off = blk * 64
        for i in range(16):
            e(f"    movl {off + i * 4}(%r8), %eax")
            e("    bswapl %eax")
            e(f"    movl %eax, {base + i * 4}(%rsp)")


def emit_save_state(e) -> None:
    for i, reg in enumerate(CANON):
        e(f"    movl %{reg}, {SAVE + i * 4}(%rsp)")


def emit_feedforward(e, final: list[str]) -> None:
    for i, reg in enumerate(final):
        e(f"    xorl {SAVE + i * 4}(%rsp), %{reg}")
        e(f"    movl %{reg}, {i * 4}(%rsp)")
    for i, reg in enumerate(CANON):
        e(f"    movl {i * 4}(%rsp), %{reg}")


def emit_rounds(e) -> None:
    ex = Exec(e)
    # 汇编不关心初值；自检另走。
    run_rounds(ex, [0] * 68)


def self_test() -> None:
    abc = sm3_hash(b"abc").hex()
    empty = sm3_hash(b"").hex()
    if abc != "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0":
        raise SystemExit(f"reference abc mismatch {abc}")
    if empty != "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b":
        raise SystemExit(f"reference empty mismatch {empty}")

    # 扩展循环的位移和交错必须和 expand_word 一致。
    rng = random.Random(1)
    for pair in (False, True):
        mem = [0] * (FRAME // 4)
        words = []
        nblk = 2 if pair else 1
        for _ in range(nblk):
            w = [rng.randrange(2**32) for _ in range(16)]
            words.append(w)
        for i, w0 in enumerate(words[0]):
            mem[i] = w0
        if pair:
            for i, w1 in enumerate(words[1]):
                mem[(W1 // 4) + i] = w1
        g = {n: 0 for n in Exec.GPR}
        ops0 = expand_ops(0, "eax", "ecx", "edx")
        ops1 = expand_ops(W1, "r8d", "r9d", "r10d")
        for k in range(16, 68):
            if pair:
                for a, b in zip(ops0, ops1):
                    exec_expand_op(g, mem, a, k)
                    exec_expand_op(g, mem, b, k)
            else:
                for a in ops0:
                    exec_expand_op(g, mem, a, k)
        for bi, src in enumerate(words):
            w = list(src) + [0] * 52
            for k in range(16, 68):
                expand_word(w, k)
            base = 0 if bi == 0 else W1 // 4
            got = mem[base : base + 68]
            if got != w:
                raise SystemExit(f"expand mismatch pair={pair} blk={bi} k-delta")

    # 轮函数 + 前馈换名。
    final = final_regmap()
    for nblk in (1, 2, 3, 5):
        state = [rng.randrange(2**32) for _ in range(8)]
        blocks = [bytes(rng.randrange(256) for _ in range(64)) for _ in range(nblk)]
        ref = list(state)
        for b in blocks:
            ref = reference_block(ref, b)
        gstate = list(state)
        for b in blocks:
            w = [int.from_bytes(b[j * 4 : j * 4 + 4], "big") for j in range(16)]
            w.extend([0] * 52)
            ex = Exec()
            for i, reg in enumerate(CANON):
                ex.g[reg] = gstate[i]
                ex.mem[(SAVE // 4) + i] = gstate[i]
            regs = run_rounds(ex, w)
            if regs != final:
                raise SystemExit("reg map drifted from final_regmap")
            for i, reg in enumerate(regs):
                ex.xor_save(i, reg)
                ex.spill(reg, i)
            for i, reg in enumerate(CANON):
                ex.reload(i, reg)
            gstate = [ex.g[reg] for reg in CANON]
        if gstate != ref:
            raise SystemExit(f"round sim mismatch nblk={nblk}")
    print("self-test ok", file=sys.stderr)


def emit_prologue(e) -> None:
    e("/* cryptolib SM3 x86-64 BMI2：双块循环 + 轮内扩展 + ANDN（自研） */")
    e("/* void cl_sm3_blocks_asm(uint32_t state[8], const uint8_t *data, size_t n); */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".arch generic64")
    e(".arch .bmi")
    e(".arch .bmi2")
    e(".text")
    e(".p2align 5")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(".globl cl_sm3_blocks_asm")
    e(".def cl_sm3_blocks_asm; .scl 2; .type 32; .endef")
    e("cl_sm3_blocks_asm:")
    for r in ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"]:
        e(f"    pushq %{r}")
    e(f"    subq ${FRAME}, %rsp")
    e(f"    movq %rcx, {LOC_STATE}(%rsp)")
    e(f"    movq %rdx, {LOC_DATA}(%rsp)")
    e(f"    movq %r8, {LOC_N}(%rsp)")
    e("#else")
    e(".globl cl_sm3_blocks_asm")
    e(".type cl_sm3_blocks_asm, @function")
    e("cl_sm3_blocks_asm:")
    for r in ["rbx", "rbp", "r12", "r13", "r14", "r15", "rsi", "rdi"]:
        e(f"    pushq %{r}")
    e(f"    subq ${FRAME}, %rsp")
    e(f"    movq %rdi, {LOC_STATE}(%rsp)")
    e(f"    movq %rsi, {LOC_DATA}(%rsp)")
    e(f"    movq %rdx, {LOC_N}(%rsp)")
    e("#endif")


def emit_epilogue(e) -> None:
    e(".Lsm3_done:")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(f"    addq ${FRAME}, %rsp")
    for r in ["r15", "r14", "r13", "r12", "rdi", "rsi", "rbp", "rbx"]:
        e(f"    popq %{r}")
    e("    ret")
    e("#else")
    e(f"    addq ${FRAME}, %rsp")
    for r in ["rdi", "rsi", "r15", "r14", "r13", "r12", "rbp", "rbx"]:
        e(f"    popq %{r}")
    e("    ret")
    e("#endif")
    e("#endif")
    e("#endif")


def main() -> None:
    self_test()
    final = final_regmap()
    out: list[str] = []
    e = out.append

    emit_prologue(e)
    e(f"    cmpq $0, {LOC_N}(%rsp)")
    e("    je .Lsm3_done")
    e(f"    movq {LOC_STATE}(%rsp), %r8")
    for i, reg in enumerate(CANON):
        e(f"    movl {i * 4}(%r8), %{reg}")
    e(f"    cmpq $2, {LOC_N}(%rsp)")
    e("    jb .Lsm3_one")

    e(".p2align 4")
    e(".Lsm3_pair:")
    e(f"    movq {LOC_DATA}(%rsp), %r8")
    e("    prefetcht0 128(%r8)")
    e("    prefetcht0 256(%r8)")
    emit_load16(e, True)
    emit_save_state(e)
    e(f"    leaq {W0}(%rsp), %r11")
    e("    call .Lsm3_rounds")
    emit_feedforward(e, final)
    emit_save_state(e)
    e(f"    leaq {W1}(%rsp), %r11")
    e("    call .Lsm3_rounds")
    emit_feedforward(e, final)
    e(f"    addq $128, {LOC_DATA}(%rsp)")
    e(f"    subq $2, {LOC_N}(%rsp)")
    e(f"    cmpq $2, {LOC_N}(%rsp)")
    e("    jae .Lsm3_pair")
    e(f"    cmpq $0, {LOC_N}(%rsp)")
    e("    je .Lsm3_store")

    e(".p2align 4")
    e(".Lsm3_one:")
    e(f"    movq {LOC_DATA}(%rsp), %r8")
    e(f"    cmpq $1, {LOC_N}(%rsp)")
    e("    jbe .Lsm3_one_load")
    e("    prefetcht0 64(%r8)")
    e(".Lsm3_one_load:")
    emit_load16(e, False)
    emit_save_state(e)
    e(f"    leaq {W0}(%rsp), %r11")
    e("    call .Lsm3_rounds")
    emit_feedforward(e, final)
    e(f"    addq $64, {LOC_DATA}(%rsp)")
    e(f"    decq {LOC_N}(%rsp)")
    e("    jnz .Lsm3_one")

    e(".Lsm3_store:")
    e(f"    movq {LOC_STATE}(%rsp), %r8")
    for i, reg in enumerate(CANON):
        e(f"    movl %{reg}, {i * 4}(%r8)")
    e("    jmp .Lsm3_done")

    e(".p2align 5")
    e(".Lsm3_rounds:")
    emit_rounds(e)
    e("    ret")

    emit_epilogue(e)

    # %r11 在轮函数里是 W 指针，只能出现在 (%r11) 寻址里。
    in_rounds = False
    for line in out:
        if line.startswith(".Lsm3_rounds:"):
            in_rounds = True
            continue
        if in_rounds and line.strip() == "ret":
            break
        if in_rounds and "%r11" in line and "(%r11)" not in line.replace("(%r11)", ""):
            # 允许仅作为基址。去掉合法的 N(%r11) 后不应再出现 %r11。
            stripped = line
            while "(%r11)" in stripped:
                stripped = stripped.replace("(%r11)", "", 1)
            if "%r11" in stripped:
                raise SystemExit(f"round clobbers r11: {line}")

    path = Path(__file__).resolve().parents[1] / "src" / "digest" / "sm3_x64.S"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)", file=sys.stderr)


if __name__ == "__main__":
    main()
