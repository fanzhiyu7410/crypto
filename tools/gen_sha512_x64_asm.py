#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate cryptolib SHA-512 x86-64 assembly.

两个变体共用同一套 80 轮标量轮函数（BMI2 RORX）：
  cl_sha512_blocks_asm     标量消息调度
  cl_sha512_blocks_avx512  AVX512VL 向量化消息调度（vprorq + vpternlogq）

Maj(a,b,c) = ((b^c)&(a^b))^b，b^c 用上一轮的 a^b。
标量：K+W 在寄存器折叠，不写回。T2=Σ0+Maj 软件流水到下一轮开头再加到 a。
向量：四车道调度；只用 ymm0..5（Win64 xmm6+ 非易失）。
"""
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

A, B, C, D, E, F, G, H = (
    "r12", "r13", "r14", "r15", "rbx", "rbp", "rsi", "rdi"
)

W_OFF = 0
LOC_STATE = 640
LOC_DATA = 648
LOC_N = 656
LOC_RSP = 664
FRAME = 704


def emit_function(e, name: str, vec: bool) -> None:
    blk = f".Lblk_{name}"
    done = f".Ldone_{name}"

    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(f".globl {name}")
    e(f".def {name}; .scl 2; .type 32; .endef")
    e(f"{name}:")
    for r in ("rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"):
        e(f"    pushq %{r}")
    e("#else")
    e(f".globl {name}")
    e(f".type {name}, @function")
    e(f"{name}:")
    for r in ("rbx", "rbp", "r12", "r13", "r14", "r15", "rsi", "rdi"):
        e(f"    pushq %{r}")
    e("#endif")
    e("    movq %rsp, %rax")
    e("    andq $-64, %rsp")
    e(f"    subq ${FRAME}, %rsp")
    e(f"    movq %rax, {LOC_RSP}(%rsp)")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(f"    movq %rcx, {LOC_STATE}(%rsp)")
    e(f"    movq %rdx, {LOC_DATA}(%rsp)")
    e(f"    movq %r8, {LOC_N}(%rsp)")
    e("#else")
    e(f"    movq %rdi, {LOC_STATE}(%rsp)")
    e(f"    movq %rsi, {LOC_DATA}(%rsp)")
    e(f"    movq %rdx, {LOC_N}(%rsp)")
    e("#endif")
    e(f"    cmpq $0, {LOC_N}(%rsp)")
    e(f"    je {done}")

    e(f"{blk}:")
    e(f"    movq {LOC_DATA}(%rsp), %r8")
    if vec:
        e("    vmovdqu .Lsha512_bswap(%rip), %ymm5")
        for g in range(4):
            off = g * 32
            e(f"    vmovdqu {off}(%r8), %ymm0")
            e("    vpshufb %ymm5, %ymm0, %ymm0")
            e(f"    vmovdqu %ymm0, {W_OFF + off}(%rsp)")
    else:
        for i in range(16):
            e(f"    movq {i * 8}(%r8), %rax")
            e("    bswapq %rax")
            e(f"    movq %rax, {W_OFF + i * 8}(%rsp)")

    def emit_w(i: int) -> None:
        e(f"    /* W[{i}] */")
        e(f"    movq {W_OFF + (i - 15) * 8}(%rsp), %rax")
        e("    rorxq $1, %rax, %rcx")
        e("    rorxq $8, %rax, %rdx")
        e("    shrq $7, %rax")
        e("    xorq %rcx, %rdx")
        e("    xorq %rdx, %rax")
        e(f"    movq {W_OFF + (i - 2) * 8}(%rsp), %rcx")
        e("    rorxq $19, %rcx, %rdx")
        e("    rorxq $61, %rcx, %r9")
        e("    shrq $6, %rcx")
        e("    xorq %rdx, %r9")
        e("    xorq %r9, %rcx")
        e(f"    addq {W_OFF + (i - 16) * 8}(%rsp), %rax")
        e(f"    addq {W_OFF + (i - 7) * 8}(%rsp), %rax")
        e("    addq %rcx, %rax")
        e(f"    movq %rax, {W_OFF + i * 8}(%rsp)")

    def emit_w4(j: int) -> None:
        e(f"    /* W[{j}..{j + 3}]；折进 K[{j - 16}..] */")
        e(f"    vmovdqu {W_OFF + (j - 16) * 8}(%rsp), %ymm0")
        e(f"    vmovdqu {W_OFF + (j - 15) * 8}(%rsp), %ymm1")
        e(f"    vmovdqu {W_OFF + (j - 7) * 8}(%rsp), %ymm2")
        e(f"    vmovdqu {W_OFF + (j - 2) * 8}(%rsp), %xmm3")
        e(f"    vpaddq .Lsha512_k + {(j - 16) * 8}(%rip), %ymm0, %ymm4")
        e(f"    vmovdqu %ymm4, {W_OFF + (j - 16) * 8}(%rsp)")
        e("    vprorq $1, %ymm1, %ymm4")
        e("    vprorq $8, %ymm1, %ymm5")
        e("    vpsrlq $7, %ymm1, %ymm1")
        e("    vpternlogq $0x96, %ymm1, %ymm5, %ymm4")
        e("    vpaddq %ymm2, %ymm0, %ymm0")
        e("    vpaddq %ymm4, %ymm0, %ymm0")
        e("    vprorq $19, %xmm3, %xmm4")
        e("    vprorq $61, %xmm3, %xmm5")
        e("    vpsrlq $6, %xmm3, %xmm3")
        e("    vpternlogq $0x96, %xmm3, %xmm5, %xmm4")
        e("    vpaddq %xmm4, %xmm0, %xmm1")
        e(f"    vmovdqu %xmm1, {W_OFF + j * 8}(%rsp)")
        e("    vprorq $19, %xmm1, %xmm4")
        e("    vprorq $61, %xmm1, %xmm5")
        e("    vpsrlq $6, %xmm1, %xmm1")
        e("    vpternlogq $0x96, %xmm1, %xmm5, %xmm4")
        e("    vextracti128 $1, %ymm0, %xmm2")
        e("    vpaddq %xmm4, %xmm2, %xmm2")
        e(f"    vmovdqu %xmm2, {W_OFF + (j + 2) * 8}(%rsp)")

    e(f"    movq {LOC_STATE}(%rsp), %r8")
    e(f"    movq 0(%r8), %{A}")
    e(f"    movq 8(%r8), %{B}")
    e(f"    movq 16(%r8), %{C}")
    e(f"    movq 24(%r8), %{D}")
    e(f"    movq 32(%r8), %{E}")
    e(f"    movq 40(%r8), %{F}")
    e(f"    movq 48(%r8), %{G}")
    e(f"    movq 56(%r8), %{H}")
    e(f"    movq %{B}, %r8")
    e(f"    xorq %{C}, %r8")
    e("    xorq %r10, %r10")

    ra, rb, rc, rd, re, rf, rg, rh = A, B, C, D, E, F, G, H
    for i in range(80):
        if vec:
            if (i & 3) == 0 and i + 19 <= 79:
                emit_w4(i + 16)
        else:
            wfuture = i + 16
            if 16 <= wfuture < 80:
                emit_w(wfuture)
        if vec and i == 64:
            for g in range(4):
                off = (64 + 4 * g) * 8
                e(f"    vmovdqu {W_OFF + off}(%rsp), %ymm0")
                e(f"    vpaddq .Lsha512_k + {off}(%rip), %ymm0, %ymm0")
                e(f"    vmovdqu %ymm0, {W_OFF + off}(%rsp)")
        e(f"    /* round {i} */")
        e(f"    rorxq $14, %{re}, %rax")
        e(f"    addq %r10, %{ra}")
        e(f"    rorxq $18, %{re}, %rcx")
        e(f"    rorxq $41, %{re}, %rdx")
        if not vec:
            e(f"    movq {W_OFF + i * 8}(%rsp), %r11")
            e(f"    addq .Lsha512_k + {i * 8}(%rip), %r11")
            e(f"    addq %r11, %{rh}")
        else:
            e(f"    addq {W_OFF + i * 8}(%rsp), %{rh}")
        e("    xorq %rcx, %rax")
        e("    xorq %rdx, %rax")
        e(f"    movq %{re}, %rcx")
        e(f"    andq %{rf}, %rcx")
        e(f"    andnq %{rg}, %{re}, %rdx")
        e("    xorq %rdx, %rcx")
        e(f"    addq %{rh}, %rcx")
        e("    addq %rcx, %rax")
        e(f"    rorxq $28, %{ra}, %rcx")
        e(f"    rorxq $34, %{ra}, %rdx")
        e(f"    rorxq $39, %{ra}, %r9")
        e("    xorq %rdx, %rcx")
        e("    xorq %r9, %rcx")
        e(f"    movq %{ra}, %rdx")
        e(f"    xorq %{rb}, %rdx")
        e("    andq %rdx, %r8")
        e(f"    xorq %{rb}, %r8")
        e("    addq %r8, %rcx")
        e("    movq %rdx, %r8")
        e(f"    addq %rax, %{rd}")
        e(f"    movq %rax, %{rh}")
        e("    movq %rcx, %r10")
        ra, rb, rc, rd, re, rf, rg, rh = rh, ra, rb, rc, rd, re, rf, rg

    assert (ra, rb, rc, rd, re, rf, rg, rh) == (A, B, C, D, E, F, G, H)

    e("    addq %r10, %r12")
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
    e(f"    jnz {blk}")

    e(f"{done}:")
    if vec:
        e("    vzeroupper")
    e(f"    movq {LOC_RSP}(%rsp), %rsp")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    for r in ("r15", "r14", "r13", "r12", "rdi", "rsi", "rbp", "rbx"):
        e(f"    popq %{r}")
    e("    ret")
    e("#else")
    for r in ("rdi", "rsi", "r15", "r14", "r13", "r12", "rbp", "rbx"):
        e(f"    popq %{r}")
    e("    ret")
    e("#endif")
    e("")


def main() -> None:
    out = []

    def e(s: str = "") -> None:
        out.append(s)

    e("/*")
    e(" * cryptolib SHA-512 x86-64 block transform (self-authored).")
    e(" * BMI2 RORX；Maj 复用；T2 流水；向量四车道 vprorq/vpternlogq。")
    e(" */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".section .rodata")
    e(".p2align 6")
    e(".Lsha512_bswap:")
    e("    .byte 7,6,5,4,3,2,1,0, 15,14,13,12,11,10,9,8")
    e("    .byte 7,6,5,4,3,2,1,0, 15,14,13,12,11,10,9,8")
    e(".p2align 6")
    e(".Lsha512_k:")
    for k in K:
        e(f"    .quad 0x{k:016X}")
    e(".text")
    e(".p2align 5")
    emit_function(e, "cl_sha512_blocks_asm", False)
    e(".p2align 5")
    emit_function(e, "cl_sha512_blocks_avx512", True)
    e("#endif")
    e("#endif")

    path = Path(__file__).resolve().parents[1] / "src" / "digest" / "sha512_x64.S"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
