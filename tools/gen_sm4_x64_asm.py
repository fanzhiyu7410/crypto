#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate SM4 T-table x64 assembly (1/4/8-way), self-authored.

优化：n 路逻辑旋转索引（每轮每块只回写 1 字）；1 路全寄存器展开。
"""
from pathlib import Path

SM4_SBOX = [
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2,
    0x28, 0xFB, 0x2C, 0x05, 0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3,
    0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99, 0x9C, 0x42, 0x50, 0xF4,
    0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
    0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA,
    0x75, 0x8F, 0x3F, 0xA6, 0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA,
    0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8, 0x68, 0x6B, 0x81, 0xB2,
    0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
    0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B,
    0x01, 0x21, 0x78, 0x87, 0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52,
    0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E, 0xEA, 0xBF, 0x8A, 0xD2,
    0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
    0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30,
    0xF5, 0x8C, 0xB1, 0xE3, 0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60,
    0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F, 0xD5, 0xDB, 0x37, 0x45,
    0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
    0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41,
    0x1F, 0x10, 0x5A, 0xD8, 0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD,
    0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0, 0x89, 0x69, 0x97, 0x4A,
    0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E,
    0xD7, 0xCB, 0x39, 0x48,
]


def rotl32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def sm4_l(b: int) -> int:
    return b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24)


def build_tables():
    t0, t1, t2, t3 = [], [], [], []
    for i in range(256):
        s = SM4_SBOX[i]
        t0.append(sm4_l((s << 24) & 0xFFFFFFFF))
        t1.append(sm4_l((s << 16) & 0xFFFFFFFF))
        t2.append(sm4_l((s << 8) & 0xFFFFFFFF))
        t3.append(sm4_l(s))
    return t0, t1, t2, t3


def emit_table(e, name: str, vals: list[int]) -> None:
    e(".p2align 6")
    e(f"{name}:")
    for i in range(0, 256, 4):
        chunk = ", ".join(f"0x{vals[i + j]:08x}" for j in range(4))
        e(f"    .long {chunk}")


def emit_t_fn_edx(e, dst: str) -> None:
    e("    movzbl %dl, %eax")
    e(f"    movl (%r15,%rax,4), %{dst}")
    e("    movzbl %dh, %eax")
    e(f"    xorl (%r14,%rax,4), %{dst}")
    e("    movl %edx, %eax")
    e("    shrl $16, %eax")
    e("    movzbl %al, %eax")
    e(f"    xorl (%r13,%rax,4), %{dst}")
    e("    movl %edx, %eax")
    e("    shrl $24, %eax")
    e(f"    xorl (%r12,%rax,4), %{dst}")


def emit_load_be4(e, ptr: str, off: int, regs: list[str]) -> None:
    for i, r in enumerate(regs):
        e(f"    movl {off + i * 4}(%{ptr}), %{r}")
        e(f"    bswapl %{r}")


def emit_load_t_bases(e) -> None:
    e("    leaq SM4_T0(%rip), %r12")
    e("    leaq SM4_T1(%rip), %r13")
    e("    leaq SM4_T2(%rip), %r14")
    e("    leaq SM4_T3(%rip), %r15")


def emit_crypt1(e, in_reg: str) -> None:
    # 状态 ebx/ecx/ebp/r8d；T 结果必须落在非 eax 的临时寄存器（eax 被查表索引占用）
    regs = ["ebx", "ecx", "ebp", "r8d"]
    emit_load_be4(e, in_reg, 0, regs)
    for rnd in range(32):
        x0, x1, x2, x3 = regs
        e(f"    movl {rnd * 4}(%rsi), %edx")
        e(f"    xorl %{x1}, %edx")
        e(f"    xorl %{x2}, %edx")
        e(f"    xorl %{x3}, %edx")
        emit_t_fn_edx(e, "r9d")
        e(f"    xorl %{x0}, %r9d")
        e(f"    movl %r9d, %{x0}")
        regs = [regs[1], regs[2], regs[3], regs[0]]
    for i, r in enumerate([regs[3], regs[2], regs[1], regs[0]]):
        e(f"    movl %{r}, %eax")
        e("    bswapl %eax")
        e(f"    movl %eax, {i * 4}(%rdi)")


def emit_crypt_n(e, n: int) -> None:
    st_bytes = ((4 * n * 4 + 15) // 16) * 16
    e(f"    subq ${st_bytes}, %rsp")
    for b in range(n):
        tmps = ["eax", "ebx", "ecx", "edx"]
        emit_load_be4(e, "r11", b * 16, tmps)
        e(f"    movl %eax, {0 * n * 4 + b * 4}(%rsp)")
        e(f"    movl %ebx, {1 * n * 4 + b * 4}(%rsp)")
        e(f"    movl %ecx, {2 * n * 4 + b * 4}(%rsp)")
        e(f"    movl %edx, {3 * n * 4 + b * 4}(%rsp)")

    idx = [0, 1, 2, 3]
    for rnd in range(32):
        e(f"    movl {rnd * 4}(%rsi), %r8d")
        for b in range(n):
            i0, i1, i2, i3 = idx
            e(f"    movl {i1 * n * 4 + b * 4}(%rsp), %edx")
            e(f"    xorl {i2 * n * 4 + b * 4}(%rsp), %edx")
            e(f"    xorl {i3 * n * 4 + b * 4}(%rsp), %edx")
            e("    xorl %r8d, %edx")
            emit_t_fn_edx(e, "ecx")
            e(f"    xorl {i0 * n * 4 + b * 4}(%rsp), %ecx")
            e(f"    movl %ecx, {i0 * n * 4 + b * 4}(%rsp)")
        idx = [idx[1], idx[2], idx[3], idx[0]]

    for b in range(n):
        for oi, li in enumerate([idx[3], idx[2], idx[1], idx[0]]):
            e(f"    movl {li * n * 4 + b * 4}(%rsp), %eax")
            e("    bswapl %eax")
            e(f"    movl %eax, {b * 16 + oi * 4}(%rdi)")
    e(f"    addq ${st_bytes}, %rsp")


def emit_fn(e, name: str, n: int, win64: bool) -> None:
    e(f".globl {name}")
    if win64:
        e(f".def {name}; .scl 2; .type 32; .endef")
    else:
        e(f".type {name}, @function")
    e(f"{name}:")
    if win64:
        for r in ["rbx", "rsi", "rdi", "rbp", "r12", "r13", "r14", "r15"]:
            e(f"    pushq %{r}")
        e("    movq %rcx, %rsi")
        if n == 1:
            e("    movq %r8, %rdi")
            emit_load_t_bases(e)
            emit_crypt1(e, "rdx")
        else:
            e("    movq %rdx, %r11")
            e("    movq %r8, %rdi")
            emit_load_t_bases(e)
            emit_crypt_n(e, n)
        for r in ["r15", "r14", "r13", "r12", "rbp", "rdi", "rsi", "rbx"]:
            e(f"    popq %{r}")
    else:
        for r in ["rbx", "rbp", "r12", "r13", "r14", "r15"]:
            e(f"    pushq %{r}")
        e("    movq %rdi, %rax")
        e("    movq %rsi, %r11")
        e("    movq %rdx, %rdi")
        e("    movq %rax, %rsi")
        emit_load_t_bases(e)
        if n == 1:
            emit_crypt1(e, "r11")
        else:
            emit_crypt_n(e, n)
        for r in ["r15", "r14", "r13", "r12", "rbp", "rbx"]:
            e(f"    popq %{r}")
    e("    ret")


def main() -> None:
    t0, t1, t2, t3 = build_tables()
    out: list[str] = []
    e = out.append
    fns = [
        ("cl_sm4_crypt1_asm", 1),
        ("cl_sm4_crypt4_asm", 4),
        ("cl_sm4_crypt8_asm", 8),
    ]

    e("/* cryptolib SM4 T-table x64 (self-authored) */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e('.section .rdata,"dr"')
    e("#else")
    e(".section .rodata")
    e("#endif")
    emit_table(e, "SM4_T0", t0)
    emit_table(e, "SM4_T1", t1)
    emit_table(e, "SM4_T2", t2)
    emit_table(e, "SM4_T3", t3)
    e(".text")
    e(".p2align 5")

    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    for name, n in fns:
        emit_fn(e, name, n, True)
    e("#else")
    for name, n in fns:
        emit_fn(e, name, n, False)
    e("#endif")
    e("#endif")
    e("#endif")

    path = (
        Path(__file__).resolve().parents[1] / "src" / "symmetric" / "sm4_x64.S"
    )
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
