#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate cryptolib SHA-512 x86-64 assembly.

两个变体共用同一套 80 轮标量轮函数（BMI2 RORX）：
  cl_sha512_blocks_asm     标量消息调度
  cl_sha512_blocks_avx512  AVX512VL 向量化消息调度（vprorq + vpternlogq）

Maj(a,b,c) = ((b^c)&(a^b))^b，b^c 用上一轮的 a^b，少一次加载和一次与。

栈槽在轮函数使用时已是 K+W。向量调度仍从栈读原始 W；一组 4 字被
最后一次装入后立刻 vpaddq 对应的 K 写回。标量则在该字最后一次被读完后
经寄存器加上 K。轮内只做一次 h+=(K+W)，放在 Σ1 的三条 rorx 之前。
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

# a..h 放在被调用者保存寄存器中
A, B, C, D, E, F, G, H = (
    "r12", "r13", "r14", "r15", "rbx", "rbp", "rsi", "rdi"
)

# 80 个 qword：轮函数读到的就是 K+W。标量在轮前才把 K 加进同一槽。
W_OFF = 0
LOC_STATE = 640
LOC_DATA = 648
LOC_N = 656
LOC_RSP = 664
# 64 字节对齐后的帧长。
FRAME = 704


def emit_function(e, name: str, vec: bool) -> None:
    blk = f".Lblk_{name}"
    done = f".Ldone_{name}"

    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(f".globl {name}")
    e(f".def {name}; .scl 2; .type 32; .endef")
    e(f"{name}:")
    e("    pushq %rbx")
    e("    pushq %rbp")
    e("    pushq %rsi")
    e("    pushq %rdi")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    e("#else")
    e(f".globl {name}")
    e(f".type {name}, @function")
    e(f"{name}:")
    e("    pushq %rbx")
    e("    pushq %rbp")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    e("    pushq %rsi")
    e("    pushq %rdi")
    e("#endif")
    # 8 次 push 不改变 rsp mod 64。再对齐到 64B，ymm 的 K/W 搬运少跨缓存行。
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
        # 先放原始 W。K 要等这一组被调度最后一次读完再加。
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
        e(f"    /* W[{i}]，提前 16 轮调度 */")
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
        """一次算 W[j..j+3]，四车道。新字先按原始 W 落栈。

        入口四条加载之后，W[j-16..j-13] 不会再被调度读到，立刻 vpaddq K 写回。
        ymm0 仍是原始值，后面的 σ 用寄存器里的副本。
        """
        e(f"    /* W[{j}..{j + 3}]，四车道；折进 K[{j - 16}..{j - 13}] */")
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
    # r8 = b^c，供下一轮 Maj 复用，少两条与运算。
    e(f"    movq %{B}, %r8")
    e(f"    xorq %{C}, %r8")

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
            # 最后一次调度在第 60 轮。W[64..79] 没有下一组去消费，这里一次折进 K。
            for g in range(4):
                off = (64 + 4 * g) * 8
                e(f"    vmovdqu {W_OFF + off}(%rsp), %ymm0")
                e(f"    vpaddq .Lsha512_k + {off}(%rip), %ymm0, %ymm0")
                e(f"    vmovdqu %ymm0, {W_OFF + off}(%rsp)")
        e(f"    /* round {i} */")
        if not vec:
            # 调度已经读完原始 W[i]。add 不能两个都是内存，经 rax 折进 K。
            e(f"    movq {W_OFF + i * 8}(%rsp), %rax")
            e(f"    addq .Lsha512_k + {i * 8}(%rip), %rax")
            e(f"    movq %rax, {W_OFF + i * 8}(%rsp)")
        # h += K+W 先于 Σ1。h 不参与这三条 rorx，加载延迟与旋转重叠。
        e(f"    addq {W_OFF + i * 8}(%rsp), %{rh}")
        e(f"    rorxq $14, %{re}, %rax")
        e(f"    rorxq $18, %{re}, %rcx")
        e(f"    rorxq $41, %{re}, %rdx")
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
        # Maj(a,b,c) = ((b^c) & (a^b)) ^ b，b^c 来自上一轮留下的 a^b。
        e(f"    movq %{ra}, %rdx")
        e(f"    xorq %{rb}, %rdx")
        e("    andq %rdx, %r8")
        e(f"    xorq %{rb}, %r8")
        e("    addq %r8, %rcx")
        e("    movq %rdx, %r8")
        e(f"    addq %rax, %{rd}")
        # new_a = T1 + (Sigma0+Maj)：用三操作数 lea 直接写入状态寄存器，
        # 省掉一条 add+mov 中的 mov。
        e(f"    leaq (%rax,%rcx), %{rh}")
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
    e(f"    jnz {blk}")

    e(f"{done}:")
    if vec:
        e("    vzeroupper")
    e(f"    movq {LOC_RSP}(%rsp), %rsp")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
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
    e("")


def main() -> None:
    out = []

    def e(s: str = "") -> None:
        out.append(s)

    e("/*")
    e(" * cryptolib SHA-512 x86-64 block transform (self-authored).")
    e(" * BMI2 RORX 轮函数。Maj 复用上一轮 a^b 作为 b^c。")
    e(" * K 在调度时加进 W，栈上保留原始 W 与 K+W；轮内不再加 K。")
    e(" * h+=(K+W) 提前到 Σ1 的 rorx 之前。AVX512VL 变体向量化调度并用 vpshufb 换字节。")
    e(" * Win64 (rcx,rdx,r8) / SysV (rdi,rsi,rdx).")
    e(" * void cl_sha512_blocks_asm(uint64_t state[8], const uint8_t *data, size_t n);")
    e(" * void cl_sha512_blocks_avx512(uint64_t state[8], const uint8_t *data, size_t n);")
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

    e("#endif /* GNUC */")
    e("#endif /* x86_64 */")

    root = Path(__file__).resolve().parents[1]
    path = root / "src" / "digest" / "sha512_x64.S"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
