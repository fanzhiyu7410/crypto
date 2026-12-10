#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate cryptolib SHA-512 x86-64 assembly (self-authored, BMI2 RORX)."""
from pathlib import Path

K = [
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
    0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
    0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
    0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
    0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
    0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
    0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
    0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
    0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
    0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
]

# a..h in callee-saved regs
A, B, C, D, E, F, G, H = (
    "r12", "r13", "r14", "r15", "rbx", "rbp", "rsi", "rdi"
)

W_BYTES = 640
LOC_STATE = W_BYTES
LOC_DATA = W_BYTES + 8
LOC_N = W_BYTES + 16
FRAME = W_BYTES + 32


def main() -> None:
    out: list[str] = []

    def e(s: str = "") -> None:
        out.append(s)

    e("/*")
    e(" * cryptolib SHA-512 x86-64 block transform (self-authored).")
    e(" * BMI2 RORX. Win64 (rcx,rdx,r8) / SysV (rdi,rsi,rdx).")
    e(" * void cl_sha512_blocks_asm(uint64_t state[8], const uint8_t *data, size_t n);")
    e(" */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".text")
    e(".p2align 5")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(".globl cl_sha512_blocks_asm")
    e(".def cl_sha512_blocks_asm; .scl 2; .type 32; .endef")
    e("cl_sha512_blocks_asm:")
    e("    pushq %rbx")
    e("    pushq %rbp")
    e("    pushq %rsi")
    e("    pushq %rdi")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    e(f"    subq ${FRAME}, %rsp")
    e(f"    movq %rcx, {LOC_STATE}(%rsp)")
    e(f"    movq %rdx, {LOC_DATA}(%rsp)")
    e(f"    movq %r8, {LOC_N}(%rsp)")
    e("#else")
    e(".globl cl_sha512_blocks_asm")
    e(".type cl_sha512_blocks_asm, @function")
    e("cl_sha512_blocks_asm:")
    e("    pushq %rbx")
    e("    pushq %rbp")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    # SysV: also need rsi/rdi for a..h mapping — push them too
    e("    pushq %rsi")
    e("    pushq %rdi")
    e(f"    subq ${FRAME}, %rsp")
    e(f"    movq %rdi, {LOC_STATE}(%rsp)")
    e(f"    movq %rsi, {LOC_DATA}(%rsp)")
    e(f"    movq %rdx, {LOC_N}(%rsp)")
    e("#endif")
    e(f"    cmpq $0, {LOC_N}(%rsp)")
    e("    je .Lsha512_done")

    e(".Lsha512_block:")
    e(f"    movq {LOC_DATA}(%rsp), %r8")
    for i in range(16):
        e(f"    movq {i * 8}(%r8), %rax")
        e("    bswapq %rax")
        e(f"    movq %rax, {i * 8}(%rsp)")
    for i in range(16, 80):
        e(f"    movq {(i - 15) * 8}(%rsp), %rax")
        e("    rorxq $1, %rax, %rcx")
        e("    rorxq $8, %rax, %rdx")
        e("    shrq $7, %rax")
        e("    xorq %rcx, %rdx")
        e("    xorq %rdx, %rax")
        e(f"    movq {(i - 2) * 8}(%rsp), %rcx")
        e("    rorxq $19, %rcx, %rdx")
        e("    rorxq $61, %rcx, %r9")
        e("    shrq $6, %rcx")
        e("    xorq %rdx, %r9")
        e("    xorq %r9, %rcx")
        e(f"    addq {(i - 16) * 8}(%rsp), %rax")
        e(f"    addq {(i - 7) * 8}(%rsp), %rax")
        e("    addq %rcx, %rax")
        e(f"    movq %rax, {i * 8}(%rsp)")

    e(f"    movq {LOC_STATE}(%rsp), %r8")
    e(f"    movq 0(%r8), %{A}")
    e(f"    movq 8(%r8), %{B}")
    e(f"    movq 16(%r8), %{C}")
    e(f"    movq 24(%r8), %{D}")
    e(f"    movq 32(%r8), %{E}")
    e(f"    movq 40(%r8), %{F}")
    e(f"    movq 48(%r8), %{G}")
    e(f"    movq 56(%r8), %{H}")

    ra, rb, rc, rd, re, rf, rg, rh = A, B, C, D, E, F, G, H
    for i in range(80):
        e(f"    /* round {i} */")
        e(f"    rorxq $14, %{re}, %rax")
        e(f"    rorxq $18, %{re}, %rcx")
        e(f"    rorxq $41, %{re}, %rdx")
        e("    xorq %rcx, %rax")
        e("    xorq %rdx, %rax")
        e(f"    movq %{re}, %rcx")
        e(f"    andq %{rf}, %rcx")
        e(f"    movq %{re}, %rdx")
        e("    notq %rdx")
        e(f"    andq %{rg}, %rdx")
        e("    xorq %rdx, %rcx")
        e("    addq %rcx, %rax")
        e(f"    addq %{rh}, %rax")
        e(f"    movabsq $0x{K[i]:016X}, %rcx")
        e("    addq %rcx, %rax")
        e(f"    addq {i * 8}(%rsp), %rax")
        e(f"    rorxq $28, %{ra}, %rcx")
        e(f"    rorxq $34, %{ra}, %rdx")
        e(f"    rorxq $39, %{ra}, %r9")
        e("    xorq %rdx, %rcx")
        e("    xorq %r9, %rcx")
        e(f"    movq %{ra}, %rdx")
        e(f"    andq %{rb}, %rdx")
        e(f"    movq %{ra}, %r9")
        e(f"    andq %{rc}, %r9")
        e(f"    movq %{rb}, %r10")
        e(f"    andq %{rc}, %r10")
        e("    xorq %r9, %rdx")
        e("    xorq %r10, %rdx")
        e("    addq %rdx, %rcx")
        e(f"    addq %rax, %{rd}")
        e("    addq %rcx, %rax")
        e(f"    movq %rax, %{rh}")
        ra, rb, rc, rd, re, rf, rg, rh = rh, ra, rb, rc, rd, re, rf, rg

    assert (ra, rb, rc, rd, re, rf, rg, rh) == (A, B, C, D, E, F, G, H)

    e(f"    movq {LOC_STATE}(%rsp), %r8")
    e(f"    addq %{A}, 0(%r8)")
    e(f"    addq %{B}, 8(%r8)")
    e(f"    addq %{C}, 16(%r8)")
    e(f"    addq %{D}, 24(%r8)")
    e(f"    addq %{E}, 32(%r8)")
    e(f"    addq %{F}, 40(%r8)")
    e(f"    addq %{G}, 48(%r8)")
    e(f"    addq %{H}, 56(%r8)")
    e(f"    addq $128, {LOC_DATA}(%rsp)")
    e(f"    decq {LOC_N}(%rsp)")
    e("    jnz .Lsha512_block")

    e(".Lsha512_done:")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(f"    addq ${FRAME}, %rsp")
    e("    popq %r15")
    e("    popq %r14")
    e("    popq %r13")
    e("    popq %r12")
    e("    popq %rdi")
    e("    popq %rsi")
    e("    popq %rbp")
    e("    popq %rbx")
    e("    ret")
    e("#else")
    e(f"    addq ${FRAME}, %rsp")
    e("    popq %rdi")
    e("    popq %rsi")
    e("    popq %r15")
    e("    popq %r14")
    e("    popq %r13")
    e("    popq %r12")
    e("    popq %rbp")
    e("    popq %rbx")
    e("    ret")
    e("#endif")
    e("#endif /* GNUC */")
    e("#endif /* x86_64 */")

    root = Path(__file__).resolve().parents[1]
    path = root / "src" / "digest" / "sha512_x64.S"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
