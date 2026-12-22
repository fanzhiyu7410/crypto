#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate SHA-256 BMI2 soft asm + SHA-NI asm (self-authored, single-stream)."""
from pathlib import Path

K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
    0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
    0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
    0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
    0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
    0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

A, B, C, D, E, F, G, H = (
    "r12d", "r13d", "r14d", "r15d", "ebx", "ebp", "esi", "edi"
)
SAVE, LOC_STATE, LOC_DATA, LOC_N, FRAME = 64, 96, 104, 112, 128

KQ = [
    (0xE9B5DBA5B5C0FBCF, 0x71374491428A2F98),
    (0xAB1C5ED5923F82A4, 0x59F111F13956C25B),
    (0x550C7DC3243185BE, 0x12835B01D807AA98),
    (0xC19BF1749BDC06A7, 0x80DEB1FE72BE5D74),
    (0x240CA1CC0FC19DC6, 0xEFBE4786E49B69C1),
    (0x76F988DA5CB0A9DC, 0x4A7484AA2DE92C6F),
    (0xBF597FC7B00327C8, 0xA831C66D983E5152),
    (0x1429296706CA6351, 0xD5A79147C6E00BF3),
    (0x53380D134D2C6DFC, 0x2E1B213827B70A85),
    (0x92722C8581C2C92E, 0x766A0ABB650A7354),
    (0xC76C51A3C24B8B70, 0xA81A664BA2BFE8A1),
    (0x106AA070F40E3585, 0xD6990624D192E819),
    (0x34B0BCB52748774C, 0x1E376C0819A4C116),
    (0x682E6FF35B9CCA4F, 0x4ED8AA4A391C0CB3),
    (0x8CC7020884C87814, 0x78A5636F748F82EE),
    (0xC67178F2BEF9A3F7, 0xA4506CEB90BEFFFA),
]


def main() -> None:
    out: list[str] = []
    e = out.append

    e("/* cryptolib SHA-256 BMI2 + SHA-NI asm (self-authored, single-stream) */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".arch generic64")
    e(".arch .bmi")
    e(".arch .bmi2")
    e(".arch .sse4.1")
    e(".arch .sha")
    e(".text")
    e("#if defined(_WIN32)")
    e('.section .rdata,"dr"')
    e("#else")
    e(".section .rodata")
    e("#endif")
    e(".p2align 5")
    e("K256_BMI2:")
    for i in range(0, 64, 4):
        e(
            f"    .long 0x{K[i]:08X}, 0x{K[i+1]:08X}, "
            f"0x{K[i+2]:08X}, 0x{K[i+3]:08X}"
        )
    e("SHA256_NI_MASK:")
    e("    .quad 0x0c0d0e0f08090a0b, 0x0405060700010203")
    for i, (hi, lo) in enumerate(KQ):
        e(f"SHA256_NI_K{i:02d}:")
        e(f"    .quad 0x{lo:016X}, 0x{hi:016X}")
    e(".text")
    e(".p2align 5")

    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(".globl cl_sha256_blocks_asm")
    e(".def cl_sha256_blocks_asm; .scl 2; .type 32; .endef")
    e("cl_sha256_blocks_asm:")
    for r in ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"]:
        e(f"    pushq %{r}")
    e(f"    subq ${FRAME}, %rsp")
    e(f"    movq %rcx, {LOC_STATE}(%rsp)")
    e(f"    movq %rdx, {LOC_DATA}(%rsp)")
    e(f"    movq %r8, {LOC_N}(%rsp)")
    e("#else")
    e(".globl cl_sha256_blocks_asm")
    e(".type cl_sha256_blocks_asm, @function")
    e("cl_sha256_blocks_asm:")
    for r in ["rbx", "rbp", "r12", "r13", "r14", "r15", "rsi", "rdi"]:
        e(f"    pushq %{r}")
    e(f"    subq ${FRAME}, %rsp")
    e(f"    movq %rdi, {LOC_STATE}(%rsp)")
    e(f"    movq %rsi, {LOC_DATA}(%rsp)")
    e(f"    movq %rdx, {LOC_N}(%rsp)")
    e("#endif")
    e(f"    cmpq $0, {LOC_N}(%rsp)")
    e("    je .Lsha256_done")
    e(f"    movq {LOC_STATE}(%rsp), %r8")
    for i, reg in enumerate([A, B, C, D, E, F, G, H]):
        e(f"    movl {i * 4}(%r8), %{reg}")

    e(".Lsha256_block:")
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

    ra, rb, rc, rd, re, rf, rg, rh = A, B, C, D, E, F, G, H

    def round_i(i: int, wo: int) -> None:
        nonlocal ra, rb, rc, rd, re, rf, rg, rh
        e(f"    rorxl $6, %{re}, %eax")
        e(f"    rorxl $11, %{re}, %ecx")
        e(f"    rorxl $25, %{re}, %edx")
        e("    xorl %ecx, %eax")
        e("    xorl %edx, %eax")
        e(f"    movl %{re}, %ecx")
        e(f"    andl %{rf}, %ecx")
        e(f"    andnl %{rg}, %{re}, %edx")
        e("    xorl %edx, %ecx")
        e("    addl %ecx, %eax")
        e(f"    addl %{rh}, %eax")
        e(f"    addl K256_BMI2+{i * 4}(%rip), %eax")
        e(f"    addl {wo}(%rsp), %eax")
        e(f"    rorxl $2, %{ra}, %ecx")
        e(f"    rorxl $13, %{ra}, %edx")
        e(f"    rorxl $22, %{ra}, %r9d")
        e("    xorl %edx, %ecx")
        e("    xorl %r9d, %ecx")
        e(f"    movl %{ra}, %edx")
        e(f"    andl %{rb}, %edx")
        e(f"    movl %{ra}, %r9d")
        e(f"    andl %{rc}, %r9d")
        e(f"    movl %{rb}, %r10d")
        e(f"    andl %{rc}, %r10d")
        e("    xorl %r9d, %edx")
        e("    xorl %r10d, %edx")
        e("    addl %edx, %ecx")
        e(f"    addl %eax, %{rd}")
        e("    addl %ecx, %eax")
        e(f"    movl %eax, %{rh}")
        ra, rb, rc, rd, re, rf, rg, rh = rh, ra, rb, rc, rd, re, rf, rg

    def expand(i: int) -> None:
        o = (i & 15) * 4
        o2 = ((i - 2) & 15) * 4
        o7 = ((i - 7) & 15) * 4
        o15 = ((i - 15) & 15) * 4
        e(f"    movl {o15}(%rsp), %eax")
        e("    rorxl $7, %eax, %ecx")
        e("    rorxl $18, %eax, %edx")
        e("    shrl $3, %eax")
        e("    xorl %ecx, %edx")
        e("    xorl %edx, %eax")
        e(f"    movl {o2}(%rsp), %ecx")
        e("    rorxl $17, %ecx, %edx")
        e("    rorxl $19, %ecx, %r9d")
        e("    shrl $10, %ecx")
        e("    xorl %edx, %r9d")
        e("    xorl %r9d, %ecx")
        e(f"    addl {o}(%rsp), %eax")
        e(f"    addl {o7}(%rsp), %eax")
        e("    addl %ecx, %eax")
        e(f"    movl %eax, {o}(%rsp)")

    for i in range(16):
        round_i(i, i * 4)
    for i in range(16, 64):
        expand(i)
        round_i(i, (i & 15) * 4)

    assert (ra, rb, rc, rd, re, rf, rg, rh) == (A, B, C, D, E, F, G, H)

    for i, reg in enumerate([A, B, C, D, E, F, G, H]):
        e(f"    addl {SAVE + i * 4}(%rsp), %{reg}")
    e(f"    addq $64, {LOC_DATA}(%rsp)")
    e(f"    decq {LOC_N}(%rsp)")
    e("    jnz .Lsha256_block")
    e(f"    movq {LOC_STATE}(%rsp), %r8")
    for i, reg in enumerate([A, B, C, D, E, F, G, H]):
        e(f"    movl %{reg}, {i * 4}(%r8)")

    e(".Lsha256_done:")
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

    e("")
    e(".p2align 5")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(".globl cl_sha256_blocks_shani")
    e(".def cl_sha256_blocks_shani; .scl 2; .type 32; .endef")
    e("cl_sha256_blocks_shani:")
    e("    pushq %rbx")
    e("    pushq %rsi")
    e("    pushq %rdi")
    e("    subq $96, %rsp")
    for i, x in enumerate(range(6, 12)):
        e(f"    movdqa %xmm{x}, {i * 16}(%rsp)")
    e("    movq %rcx, %rdi")
    e("    movq %rdx, %rsi")
    e("    movq %r8, %rdx")
    e("#else")
    e(".globl cl_sha256_blocks_shani")
    e(".type cl_sha256_blocks_shani, @function")
    e("cl_sha256_blocks_shani:")
    e("    pushq %rbx")
    e("#endif")
    e("    testq %rdx, %rdx")
    e("    jz .Lshani_done")
    e("    movdqu (%rdi), %xmm1")
    e("    movdqu 16(%rdi), %xmm2")
    e("    pshufd $0xB1, %xmm1, %xmm1")
    e("    pshufd $0x1B, %xmm2, %xmm2")
    e("    movdqa %xmm1, %xmm0")
    e("    palignr $8, %xmm2, %xmm0")
    e("    pblendw $0xF0, %xmm1, %xmm2")
    e("    movdqa SHA256_NI_MASK(%rip), %xmm15")
    e(".Lshani_block:")
    e("    cmpq $1, %rdx")
    e("    jbe 2f")
    e("    prefetcht0 64(%rsi)")
    e("2:")
    e("    movdqa %xmm0, %xmm13")
    e("    movdqa %xmm2, %xmm14")
    e("    movdqu 0(%rsi), %xmm3")
    e("    pshufb %xmm15, %xmm3")
    e("    movdqa %xmm3, %xmm4")
    e("    paddd SHA256_NI_K00(%rip), %xmm4")
    e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
    e("    pshufd $0x0E, %xmm4, %xmm4")
    e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
    e("    movdqu 16(%rsi), %xmm5")
    e("    pshufb %xmm15, %xmm5")
    e("    movdqa %xmm5, %xmm4")
    e("    paddd SHA256_NI_K01(%rip), %xmm4")
    e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
    e("    pshufd $0x0E, %xmm4, %xmm4")
    e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
    e("    sha256msg1 %xmm5, %xmm3")
    e("    movdqu 32(%rsi), %xmm6")
    e("    pshufb %xmm15, %xmm6")
    e("    movdqa %xmm6, %xmm4")
    e("    paddd SHA256_NI_K02(%rip), %xmm4")
    e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
    e("    pshufd $0x0E, %xmm4, %xmm4")
    e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
    e("    sha256msg1 %xmm6, %xmm5")
    e("    movdqu 48(%rsi), %xmm7")
    e("    pshufb %xmm15, %xmm7")
    e("    movdqa %xmm7, %xmm4")
    e("    paddd SHA256_NI_K03(%rip), %xmm4")
    e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
    e("    movdqa %xmm7, %xmm1")
    e("    palignr $4, %xmm6, %xmm1")
    e("    paddd %xmm1, %xmm3")
    e("    sha256msg2 %xmm7, %xmm3")
    e("    pshufd $0x0E, %xmm4, %xmm4")
    e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
    e("    sha256msg1 %xmm7, %xmm6")

    def step(ki, mdst, ma, mb, m1s=None, m1d=None):
        e(f"    movdqa %{ma}, %xmm4")
        e(f"    paddd SHA256_NI_K{ki:02d}(%rip), %xmm4")
        e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
        e(f"    movdqa %{ma}, %xmm1")
        e(f"    palignr $4, %{mb}, %xmm1")
        e(f"    paddd %xmm1, %{mdst}")
        e(f"    sha256msg2 %{ma}, %{mdst}")
        e("    pshufd $0x0E, %xmm4, %xmm4")
        e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
        if m1s:
            e(f"    sha256msg1 %{m1s}, %{m1d}")

    step(4, "xmm5", "xmm3", "xmm7", "xmm3", "xmm7")
    step(5, "xmm6", "xmm5", "xmm3", "xmm5", "xmm3")
    step(6, "xmm7", "xmm6", "xmm5", "xmm6", "xmm5")
    step(7, "xmm3", "xmm7", "xmm6", "xmm7", "xmm6")
    step(8, "xmm5", "xmm3", "xmm7", "xmm3", "xmm7")
    step(9, "xmm6", "xmm5", "xmm3", "xmm5", "xmm3")
    step(10, "xmm7", "xmm6", "xmm5", "xmm6", "xmm5")
    step(11, "xmm3", "xmm7", "xmm6", "xmm7", "xmm6")
    step(12, "xmm5", "xmm3", "xmm7", "xmm3", "xmm7")

    e("    movdqa %xmm5, %xmm4")
    e("    paddd SHA256_NI_K13(%rip), %xmm4")
    e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
    e("    movdqa %xmm5, %xmm1")
    e("    palignr $4, %xmm3, %xmm1")
    e("    paddd %xmm1, %xmm6")
    e("    sha256msg2 %xmm5, %xmm6")
    e("    pshufd $0x0E, %xmm4, %xmm4")
    e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
    e("    movdqa %xmm6, %xmm4")
    e("    paddd SHA256_NI_K14(%rip), %xmm4")
    e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
    e("    movdqa %xmm6, %xmm1")
    e("    palignr $4, %xmm5, %xmm1")
    e("    paddd %xmm1, %xmm7")
    e("    sha256msg2 %xmm6, %xmm7")
    e("    pshufd $0x0E, %xmm4, %xmm4")
    e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
    e("    movdqa %xmm7, %xmm4")
    e("    paddd SHA256_NI_K15(%rip), %xmm4")
    e("    sha256rnds2 %xmm4, %xmm0, %xmm2")
    e("    pshufd $0x0E, %xmm4, %xmm4")
    e("    sha256rnds2 %xmm4, %xmm2, %xmm0")
    e("    paddd %xmm13, %xmm0")
    e("    paddd %xmm14, %xmm2")
    e("    addq $64, %rsi")
    e("    decq %rdx")
    e("    jnz .Lshani_block")
    e("    pshufd $0x1B, %xmm0, %xmm0")
    e("    pshufd $0xB1, %xmm2, %xmm2")
    e("    movdqa %xmm0, %xmm1")
    e("    pblendw $0xF0, %xmm2, %xmm0")
    e("    palignr $8, %xmm1, %xmm2")
    e("    movdqu %xmm0, (%rdi)")
    e("    movdqu %xmm2, 16(%rdi)")
    e(".Lshani_done:")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    for i, x in enumerate(range(6, 12)):
        e(f"    movdqa {i * 16}(%rsp), %xmm{x}")
    e("    addq $96, %rsp")
    e("    popq %rdi")
    e("    popq %rsi")
    e("    popq %rbx")
    e("    ret")
    e("#else")
    e("    popq %rbx")
    e("    ret")
    e("#endif")
    e("#endif /* GNUC */")
    e("#endif /* x86_64 */")

    root = Path(__file__).resolve().parents[1]
    path = root / "src" / "digest" / "sha256_x64.S"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
