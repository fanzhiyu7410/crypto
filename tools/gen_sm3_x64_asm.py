#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate SM3 x86-64 BMI2 assembly (self-authored, single-stream)."""
from pathlib import Path

# Tj <<< (j % 32)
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

A, B, C, D, E, F, G, H = (
    "r12d", "r13d", "r14d", "r15d", "ebx", "ebp", "esi", "edi"
)
# stack: W[68]*4=272, W1[64]*4=256 -> use W[68] then derive W1 on the fly in rounds
# Simpler: W[68]=272, SAVE=32, ptrs
W_BYTES = 272
SAVE = 272
LOC_STATE = 304
LOC_DATA = 312
LOC_N = 320
FRAME = 336


def main() -> None:
    out: list[str] = []
    e = out.append

    e("/* cryptolib SM3 x86-64 BMI2 (self-authored, single-stream) */")
    e("/* void cl_sm3_blocks_asm(uint32_t state[8], const uint8_t *data, size_t n); */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".arch generic64")
    e(".arch .bmi2")
    e(".text")
    e('.section .rdata,"dr"')
    e(".p2align 5")
    e("SM3_TJ:")
    for i in range(0, 64, 4):
        e(
            f"    .long 0x{TJ[i]:08X}, 0x{TJ[i+1]:08X}, "
            f"0x{TJ[i+2]:08X}, 0x{TJ[i+3]:08X}"
        )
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
    e(f"    cmpq $0, {LOC_N}(%rsp)")
    e("    je .Lsm3_done")
    e(f"    movq {LOC_STATE}(%rsp), %r8")
    for i, reg in enumerate([A, B, C, D, E, F, G, H]):
        e(f"    movl {i * 4}(%r8), %{reg}")

    e(".Lsm3_block:")
    e(f"    movq {LOC_DATA}(%rsp), %r8")
    e(f"    cmpq $1, {LOC_N}(%rsp)")
    e("    jbe 1f")
    e("    prefetcht0 64(%r8)")
    e("1:")
    for i, reg in enumerate([A, B, C, D, E, F, G, H]):
        e(f"    movl %{reg}, {SAVE + i * 4}(%rsp)")

    for i in range(16):
        e(f"    movl {i * 4}(%r8), %eax")
        e("    bswapl %eax")
        e(f"    movl %eax, {i * 4}(%rsp)")

    # expand W[16..67]
    for j in range(16, 68):
        # x = w[j-16] ^ w[j-9] ^ rol(w[j-3],15)
        e(f"    movl {(j - 16) * 4}(%rsp), %eax")
        e(f"    xorl {(j - 9) * 4}(%rsp), %eax")
        e(f"    movl {(j - 3) * 4}(%rsp), %ecx")
        e("    roll $15, %ecx")
        e("    xorl %ecx, %eax")
        # p1(x) = x ^ rol(x,15) ^ rol(x,23)
        e("    movl %eax, %edx")
        e("    roll $15, %edx")
        e("    movl %eax, %ecx")
        e("    roll $23, %ecx")
        e("    xorl %edx, %eax")
        e("    xorl %ecx, %eax")
        # ^ rol(w[j-13],7) ^ w[j-6]
        e(f"    movl {(j - 13) * 4}(%rsp), %ecx")
        e("    roll $7, %ecx")
        e("    xorl %ecx, %eax")
        e(f"    xorl {(j - 6) * 4}(%rsp), %eax")
        e(f"    movl %eax, {j * 4}(%rsp)")

    ra, rb, rc, rd, re, rf, rg, rh = A, B, C, D, E, F, G, H

    def round_j(j: int, ff1: bool) -> None:
        nonlocal ra, rb, rc, rd, re, rf, rg, rh
        # a12 = rol(a,12); ss1 = rol(a12+e+TJ[j],7); ss2 = ss1^a12
        e(f"    /* sm3 round {j} */")
        e(f"    movl %{ra}, %eax")
        e("    roll $12, %eax")
        e(f"    movl %{re}, %ecx")
        e("    addl %eax, %ecx")
        e(f"    addl SM3_TJ+{j * 4}(%rip), %ecx")
        e("    roll $7, %ecx")  # ss1 in ecx
        e("    movl %ecx, %edx")
        e("    xorl %eax, %edx")  # ss2 in edx
        # w1 = w[j]^w[j+4]
        e(f"    movl {j * 4}(%rsp), %r9d")
        e(f"    xorl {(j + 4) * 4}(%rsp), %r9d")
        # tt1 = FF(a,b,c) + d + ss2 + w1
        if not ff1:
            e(f"    movl %{ra}, %r10d")
            e(f"    xorl %{rb}, %r10d")
            e(f"    xorl %{rc}, %r10d")
        else:
            # (a&b)|(a&c)|(b&c)
            e(f"    movl %{ra}, %r10d")
            e(f"    andl %{rb}, %r10d")
            e(f"    movl %{ra}, %eax")
            e(f"    andl %{rc}, %eax")
            e("    orl %eax, %r10d")
            e(f"    movl %{rb}, %eax")
            e(f"    andl %{rc}, %eax")
            e("    orl %eax, %r10d")
        e(f"    addl %{rd}, %r10d")
        e("    addl %edx, %r10d")
        e("    addl %r9d, %r10d")  # tt1
        # tt2 = GG(e,f,g) + h + ss1 + w[j]
        if not ff1:
            e(f"    movl %{re}, %r9d")
            e(f"    xorl %{rf}, %r9d")
            e(f"    xorl %{rg}, %r9d")
        else:
            # (e&f)|(~e&g)
            e(f"    movl %{re}, %r9d")
            e(f"    andl %{rf}, %r9d")
            e(f"    movl %{re}, %eax")
            e("    notl %eax")
            e(f"    andl %{rg}, %eax")
            e("    orl %eax, %r9d")
        e(f"    addl %{rh}, %r9d")
        e("    addl %ecx, %r9d")
        e(f"    addl {j * 4}(%rsp), %r9d")  # tt2
        # d=c; c=rol(b,9); b=a; a=tt1; h=g; g=rol(f,19); f=e; e=p0(tt2)
        e(f"    movl %{rc}, %{rd}")
        e(f"    movl %{rb}, %eax")
        e("    roll $9, %eax")
        e(f"    movl %eax, %{rc}")
        e(f"    movl %{ra}, %{rb}")
        e(f"    movl %r10d, %{ra}")
        e(f"    movl %{rg}, %{rh}")
        e(f"    movl %{rf}, %eax")
        e("    roll $19, %eax")
        e(f"    movl %eax, %{rg}")
        e(f"    movl %{re}, %{rf}")
        # p0(tt2)= tt2 ^ rol(tt2,9) ^ rol(tt2,17)
        e("    movl %r9d, %eax")
        e("    roll $9, %eax")
        e("    movl %r9d, %ecx")
        e("    roll $17, %ecx")
        e("    xorl %eax, %r9d")
        e("    xorl %ecx, %r9d")
        e(f"    movl %r9d, %{re}")

    for j in range(16):
        round_j(j, False)
    for j in range(16, 64):
        round_j(j, True)

    # v ^= working
    for i, reg in enumerate([A, B, C, D, E, F, G, H]):
        e(f"    xorl {SAVE + i * 4}(%rsp), %{reg}")
    e(f"    addq $64, {LOC_DATA}(%rsp)")
    e(f"    decq {LOC_N}(%rsp)")
    e("    jnz .Lsm3_block")

    e(f"    movq {LOC_STATE}(%rsp), %r8")
    for i, reg in enumerate([A, B, C, D, E, F, G, H]):
        e(f"    movl %{reg}, {i * 4}(%r8)")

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

    path = Path(__file__).resolve().parents[1] / "src" / "digest" / "sm3_x64.S"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
