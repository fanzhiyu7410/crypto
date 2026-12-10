#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AES-NI CTR32 / CTR / GCM 汇编生成（自研）.

要点：
- CTR/GCM 在一次 Win64 xmm 保存内循环整段（避免每 128B 序言）
- CTR32 计数器向量化递增
- GCM：上一窗 GHASH ∥ 本窗 aesenc；Karatsuba（3×pclmul/块）
"""
from pathlib import Path


def emit_win_save(e, stack: int = 176) -> None:
    e("    pushq %rbx")
    e("    pushq %rsi")
    e("    pushq %rdi")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    e(f"    subq ${stack}, %rsp")
    for i, reg in enumerate(
        ["xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"]
    ):
        e(f"    movdqa %{reg}, {i * 16}(%rsp)")


def emit_win_restore(e, stack: int = 176) -> None:
    for i, reg in enumerate(
        ["xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"]
    ):
        e(f"    movdqa {i * 16}(%rsp), %{reg}")
    e(f"    addq ${stack}, %rsp")
    for r in ["r15", "r14", "r13", "r12", "rdi", "rsi", "rbx"]:
        e(f"    popq %{r}")
    e("    ret")


def emit_aesenc8_unrolled(e, rk: str, nr: int) -> None:
    e(f"    movdqu (%{rk}), %xmm8")
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    for r in range(1, nr):
        e(f"    movdqu {r * 16}(%{rk}), %xmm8")
        for i in range(8):
            e(f"    aesenc %xmm8, %xmm{i}")
    e(f"    movdqu {nr * 16}(%{rk}), %xmm8")
    for i in range(8):
        e(f"    aesenclast %xmm8, %xmm{i}")


def emit_aesenc8_loop(e, rk: str, rounds: str, lbl: str) -> None:
    e(f"    movdqu (%{rk}), %xmm8")
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    e("    movl $1, %edx")
    e(f".Lenc_{lbl}:")
    e(f"    cmpl %{rounds}, %edx")
    e(f"    jge .Lenc_last_{lbl}")
    e("    movslq %edx, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk},%rax), %xmm8")
    for i in range(8):
        e(f"    aesenc %xmm8, %xmm{i}")
    e("    addl $1, %edx")
    e(f"    jmp .Lenc_{lbl}")
    e(f".Lenc_last_{lbl}:")
    e(f"    movslq %{rounds}, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk},%rax), %xmm8")
    for i in range(8):
        e(f"    aesenclast %xmm8, %xmm{i}")


def emit_aesenc8_dispatch(e, rk: str, rounds: str, lbl: str) -> None:
    e(f"    cmpl $10, %{rounds}")
    e(f"    je .Lu10_{lbl}")
    e(f"    cmpl $14, %{rounds}")
    e(f"    je .Lu14_{lbl}")
    emit_aesenc8_loop(e, rk, rounds, lbl)
    e(f"    jmp .Lenc_done_{lbl}")
    e(f".Lu10_{lbl}:")
    emit_aesenc8_unrolled(e, rk, 10)
    e(f"    jmp .Lenc_done_{lbl}")
    e(f".Lu14_{lbl}:")
    emit_aesenc8_unrolled(e, rk, 14)
    e(f".Lenc_done_{lbl}:")


def emit_xor_store8(e, inn: str, out: str) -> None:
    for i in range(8):
        e(f"    movdqu {i * 16}(%{inn}), %xmm8")
        e(f"    pxor %xmm8, %xmm{i}")
        e(f"    movdqu %xmm{i}, {i * 16}(%{out})")


def emit_ctr32_prep(e, ctr: str) -> None:
    """Build 8 counters in xmm0-7; update *ctr. Uses eax/edx/xmm15."""
    e(f"    movdqu (%{ctr}), %xmm15")
    e("    pextrd $3, %xmm15, %eax")
    e("    bswapl %eax")
    for i in range(8):
        e(f"    movdqa %xmm15, %xmm{i}")
        e("    addl $1, %eax")
        e("    movl %eax, %edx")
        e("    bswapl %edx")
        e(f"    pinsrd $3, %edx, %xmm{i}")
    e("    movl %eax, %edx")
    e("    bswapl %edx")
    e("    pinsrd $3, %edx, %xmm15")
    e(f"    movdqu %xmm15, (%{ctr})")


def emit_ctr128_prep(e, ctr: str) -> None:
    """Full 128-bit BE counter +1 ×8 into xmm0-7; update *ctr."""
    e(f"    movdqu (%{ctr}), %xmm15")
    e("    leaq AESNI_BSWAP(%rip), %rax")
    e("    movdqa (%rax), %xmm14")
    for i in range(8):
        e(f"    movdqa %xmm15, %xmm{i}")
        e("    movdqa %xmm15, %xmm9")
        e("    pshufb %xmm14, %xmm9")
        e("    movq %xmm9, %rax")
        e("    addq $1, %rax")
        e("    pextrq $1, %xmm9, %rdx")
        e("    adcq $0, %rdx")
        e("    movq %rax, %xmm9")
        e("    pinsrq $1, %rdx, %xmm9")
        e("    pshufb %xmm14, %xmm9")
        e("    movdqa %xmm9, %xmm15")
    e(f"    movdqu %xmm15, (%{ctr})")


def emit_clmul_prod(e, a: str, b: str, lo: str, hi: str) -> None:
    """Karatsuba 3×pclmul（不破坏 a/b 原值语义：先算完再构 xor）。Temps xmm8-13."""
    e(f"    movdqa %{a}, %xmm10")
    e(f"    pclmulqdq $0x00, %{b}, %xmm10")  # a0*b0
    e(f"    movdqa %{a}, %xmm11")
    e(f"    pclmulqdq $0x11, %{b}, %xmm11")  # a1*b1
    e(f"    movdqa %{a}, %xmm12")
    e("    pshufd $0x4e, %xmm12, %xmm8")
    e("    pxor %xmm8, %xmm12")  # a0⊕a1
    e(f"    movdqa %{b}, %xmm13")
    e("    pshufd $0x4e, %xmm13, %xmm8")
    e("    pxor %xmm8, %xmm13")  # b0⊕b1
    e("    pclmulqdq $0x00, %xmm13, %xmm12")
    e("    pxor %xmm10, %xmm12")
    e("    pxor %xmm11, %xmm12")
    e("    movdqa %xmm12, %xmm13")
    e("    pslldq $8, %xmm13")
    e("    psrldq $8, %xmm12")
    e("    pxor %xmm13, %xmm10")
    e("    pxor %xmm12, %xmm11")
    e(f"    pxor %xmm10, %{lo}")
    e(f"    pxor %xmm11, %{hi}")


def emit_ghash_reduce(e, lo: str, hi: str, out: str) -> None:
    e(f"    movdqa %{lo}, %xmm10")
    e(f"    movdqa %{hi}, %xmm11")
    e("    movdqa %xmm10, %xmm12")
    e("    psrld $31, %xmm12")
    e("    movdqa %xmm11, %xmm13")
    e("    psrld $31, %xmm13")
    e("    pslld $1, %xmm10")
    e("    pslld $1, %xmm11")
    e("    movdqa %xmm12, %xmm8")
    e("    pslldq $4, %xmm8")
    e("    pslldq $4, %xmm13")
    e("    psrldq $12, %xmm12")
    e("    por %xmm12, %xmm13")
    e("    por %xmm8, %xmm10")
    e("    por %xmm13, %xmm11")
    e("    movdqa %xmm10, %xmm12")
    e("    pslld $31, %xmm12")
    e("    movdqa %xmm10, %xmm13")
    e("    pslld $30, %xmm13")
    e("    pxor %xmm13, %xmm12")
    e("    movdqa %xmm10, %xmm13")
    e("    pslld $25, %xmm13")
    e("    pxor %xmm13, %xmm12")
    e("    movdqa %xmm12, %xmm13")
    e("    psrldq $4, %xmm13")
    e("    pslldq $12, %xmm12")
    e("    pxor %xmm12, %xmm10")
    e("    movdqa %xmm10, %xmm12")
    e("    psrld $1, %xmm12")
    e("    movdqa %xmm10, %xmm8")
    e("    psrld $2, %xmm8")
    e("    pxor %xmm8, %xmm12")
    e("    movdqa %xmm10, %xmm8")
    e("    psrld $7, %xmm8")
    e("    pxor %xmm8, %xmm12")
    e("    pxor %xmm13, %xmm12")
    e("    pxor %xmm12, %xmm10")
    e("    pxor %xmm10, %xmm11")
    e(f"    movdqa %xmm11, %{out}")


def emit_load_h_stack(e, pow_hi: str, pow_lo: str) -> None:
    """Load H^1..H^8 into rsp+176 .. rsp+176+127 (idx 0 = H^1 at +176)."""
    for i in range(8):
        e(f"    movq {i * 8}(%{pow_hi}), %rax")
        e(f"    movq {i * 8}(%{pow_lo}), %rdx")
        e("    movq %rdx, %xmm8")
        e("    pinsrq $1, %rax, %xmm8")
        e(f"    movdqa %xmm8, {176 + i * 16}(%rsp)")


def emit_ghash8_from(e, src: str, y_hi: str, y_lo: str, lbl: str) -> None:
    """GHASH 8 blocks from src; H powers at rsp+176; Karatsuba; update Y."""
    e(f"    movq (%{y_hi}), %rax")
    e(f"    movq (%{y_lo}), %rdx")
    e("    movq %rdx, %xmm8")
    e("    pinsrq $1, %rax, %xmm8")
    e("    leaq AESNI_BSWAP(%rip), %rax")
    e("    movdqa (%rax), %xmm9")
    e("    pxor %xmm14, %xmm14")
    e("    pxor %xmm15, %xmm15")
    # X0 ^= Y, * H^8 (stack idx 7)
    e(f"    movdqu 0(%{src}), %xmm10")
    e("    pshufb %xmm9, %xmm10")
    e("    pxor %xmm8, %xmm10")
    e("    movdqa 176+112(%rsp), %xmm11")  # H^8
    # karatsuba needs a in named reg - use movdqa to xmm8
    e("    movdqa %xmm10, %xmm8")
    e("    movdqa %xmm11, %xmm9")
    emit_clmul_prod(e, "xmm8", "xmm9", "xmm14", "xmm15")
    for bi, hi in enumerate([6, 5, 4, 3, 2, 1, 0]):
        off = (bi + 1) * 16
        e("    leaq AESNI_BSWAP(%rip), %rax")
        e("    movdqa (%rax), %xmm9")
        e(f"    movdqu {off}(%{src}), %xmm8")
        e("    pshufb %xmm9, %xmm8")
        e(f"    movdqa {176 + hi * 16}(%rsp), %xmm9")
        emit_clmul_prod(e, "xmm8", "xmm9", "xmm14", "xmm15")
    emit_ghash_reduce(e, "xmm14", "xmm15", "xmm8")
    e("    movq %xmm8, %rdx")
    e("    pextrq $1, %xmm8, %rax")
    e(f"    movq %rax, (%{y_hi})")
    e(f"    movq %rdx, (%{y_lo})")


def emit_one_ghash_k(e, src: str, blk: int, h_idx: int, xor_y: bool) -> None:
    """One Karatsuba GHASH into xmm14/15; H at rsp+176+h_idx*16; Y at rsp+304."""
    e("    leaq AESNI_BSWAP(%rip), %rax")
    e("    movdqa (%rax), %xmm8")
    e(f"    movdqu {blk * 16}(%{src}), %xmm9")
    e("    pshufb %xmm8, %xmm9")
    if xor_y:
        e("    pxor 304(%rsp), %xmm9")
    e("    movdqa %xmm9, %xmm8")
    e(f"    movdqa {176 + h_idx * 16}(%rsp), %xmm9")
    emit_clmul_prod(e, "xmm8", "xmm9", "xmm14", "xmm15")


def emit_ctr_chunk(e, ctr: str, inn: str, out: str, rk: str, rounds: str, lbl: str, ctr32: bool) -> None:
    if ctr32:
        emit_ctr32_prep(e, ctr)
    else:
        emit_ctr128_prep(e, ctr)
    emit_aesenc8_dispatch(e, rk, rounds, lbl)
    emit_xor_store8(e, inn, out)


def emit_ctr_bulk(e, lbl: str, ctr32: bool, win: bool) -> None:
    """
    Registers on entry to body:
      rsi=rk ebx=rounds r10=counter r11=in rdi=out r12=nblocks
    """
    e(f"    cmpq $8, %r12")
    e(f"    jb .Lctr_done_{lbl}")
    # 按 rounds 分派外层循环，避免每窗分支
    e("    cmpl $10, %ebx")
    e(f"    je .Lctr_l10_{lbl}")
    e("    cmpl $14, %ebx")
    e(f"    je .Lctr_l14_{lbl}")
    e(f".Lctr_loop_{lbl}:")
    if ctr32:
        emit_ctr32_prep(e, "r10")
    else:
        emit_ctr128_prep(e, "r10")
    emit_aesenc8_loop(e, "rsi", "ebx", f"c_{lbl}")
    emit_xor_store8(e, "r11", "rdi")
    e("    addq $128, %r11")
    e("    addq $128, %rdi")
    e("    subq $8, %r12")
    e(f"    cmpq $8, %r12")
    e(f"    jae .Lctr_loop_{lbl}")
    e(f"    jmp .Lctr_done_{lbl}")

    e(f".Lctr_l10_{lbl}:")
    e(f".Lctr_loop10_{lbl}:")
    if ctr32:
        emit_ctr32_prep(e, "r10")
    else:
        emit_ctr128_prep(e, "r10")
    emit_aesenc8_unrolled(e, "rsi", 10)
    emit_xor_store8(e, "r11", "rdi")
    e("    addq $128, %r11")
    e("    addq $128, %rdi")
    e("    subq $8, %r12")
    e(f"    cmpq $8, %r12")
    e(f"    jae .Lctr_loop10_{lbl}")
    e(f"    jmp .Lctr_done_{lbl}")

    e(f".Lctr_l14_{lbl}:")
    e(f".Lctr_loop14_{lbl}:")
    if ctr32:
        emit_ctr32_prep(e, "r10")
    else:
        emit_ctr128_prep(e, "r10")
    emit_aesenc8_unrolled(e, "rsi", 14)
    emit_xor_store8(e, "r11", "rdi")
    e("    addq $128, %r11")
    e("    addq $128, %rdi")
    e("    subq $8, %r12")
    e(f"    cmpq $8, %r12")
    e(f"    jae .Lctr_loop14_{lbl}")
    e(f".Lctr_done_{lbl}:")
    _ = win


def emit_gcm_bulk(e, lbl: str, win: bool) -> None:
    """
    ClAesGcmBlk8 + nbytes at +80:
      r15=ptr; load fields; loop nbytes/128 with pipe.
    Stack: 0..159 xmm save, 176..303 H^1..H^8, 304 Y temp.
    """
    e("    movq 0(%r15), %rsi")
    e("    movq 8(%r15), %r11")
    e("    movq 16(%r15), %rdi")
    e("    movq 24(%r15), %r10")
    e("    movq 32(%r15), %r12")
    e("    movq 40(%r15), %r13")
    e("    movq 48(%r15), %r8")
    e("    movq 56(%r15), %r9")
    e("    movl 64(%r15), %ebx")
    e("    movl 68(%r15), %r14d")  # encrypt
    e("    movq 80(%r15), %rcx")  # nbytes
    e("    xorq %r15, %r15")  # prev hash ptr (reuse r15)
    # preload H
    emit_load_h_stack(e, "r8", "r9")

    e(f"    cmpq $128, %rcx")
    e(f"    jb .Lgcm_flush_{lbl}")

    e(f".Lgcm_loop_{lbl}:")
    # CTR current
    emit_ctr32_prep(e, "r10")

    e(f"    testq %r15, %r15")
    e(f"    jz .Lgcm_aes_only_{lbl}")

    # Save Y for X0
    e("    movq (%r12), %rax")
    e("    movq (%r13), %rdx")
    e("    movq %rdx, %xmm8")
    e("    pinsrq $1, %rax, %xmm8")
    e("    movdqa %xmm8, 304(%rsp)")
    e("    pxor %xmm14, %xmm14")
    e("    pxor %xmm15, %xmm15")

    e("    cmpl $10, %ebx")
    e(f"    je .Lgcm_p10_{lbl}")
    e("    cmpl $14, %ebx")
    e(f"    je .Lgcm_p14_{lbl}")
    # fallback aes then ghash
    emit_aesenc8_loop(e, "rsi", "ebx", f"fb_{lbl}")
    emit_xor_store8(e, "r11", "rdi")
    emit_ghash8_from(e, "r15", "r12", "r13", f"fbg_{lbl}")
    e(f"    jmp .Lgcm_adv_{lbl}")

    e(f".Lgcm_p10_{lbl}:")
    e("    movdqu (%rsi), %xmm8")
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    for i, h in enumerate([7, 6, 5, 4, 3, 2, 1, 0]):
        emit_one_ghash_k(e, "r15", i, h, xor_y=(i == 0))
        e(f"    movdqu {(i + 1) * 16}(%rsi), %xmm8")
        for j in range(8):
            e(f"    aesenc %xmm8, %xmm{j}")
    e("    movdqu 144(%rsi), %xmm8")
    for j in range(8):
        e(f"    aesenc %xmm8, %xmm{j}")
    e("    movdqu 160(%rsi), %xmm8")
    for j in range(8):
        e(f"    aesenclast %xmm8, %xmm{j}")
    emit_xor_store8(e, "r11", "rdi")
    emit_ghash_reduce(e, "xmm14", "xmm15", "xmm8")
    e("    movq %xmm8, %rdx")
    e("    pextrq $1, %xmm8, %rax")
    e("    movq %rax, (%r12)")
    e("    movq %rdx, (%r13)")
    e(f"    jmp .Lgcm_adv_{lbl}")

    e(f".Lgcm_p14_{lbl}:")
    e("    movdqu (%rsi), %xmm8")
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    for i, h in enumerate([7, 6, 5, 4, 3, 2, 1, 0]):
        emit_one_ghash_k(e, "r15", i, h, xor_y=(i == 0))
        e(f"    movdqu {(i + 1) * 16}(%rsi), %xmm8")
        for j in range(8):
            e(f"    aesenc %xmm8, %xmm{j}")
    for r in range(9, 14):
        e(f"    movdqu {r * 16}(%rsi), %xmm8")
        for j in range(8):
            e(f"    aesenc %xmm8, %xmm{j}")
    e("    movdqu 224(%rsi), %xmm8")
    for j in range(8):
        e(f"    aesenclast %xmm8, %xmm{j}")
    emit_xor_store8(e, "r11", "rdi")
    emit_ghash_reduce(e, "xmm14", "xmm15", "xmm8")
    e("    movq %xmm8, %rdx")
    e("    pextrq $1, %xmm8, %rax")
    e("    movq %rax, (%r12)")
    e("    movq %rdx, (%r13)")
    e(f"    jmp .Lgcm_adv_{lbl}")

    e(f".Lgcm_aes_only_{lbl}:")
    emit_aesenc8_dispatch(e, "rsi", "ebx", f"ao_{lbl}")
    emit_xor_store8(e, "r11", "rdi")

    e(f".Lgcm_adv_{lbl}:")
    # prev = encrypt ? out : in
    e("    testl %r14d, %r14d")
    e(f"    jz 1f")
    e("    movq %rdi, %r15")
    e(f"    jmp 2f")
    e("1:")
    e("    movq %r11, %r15")
    e("2:")
    e("    addq $128, %r11")
    e("    addq $128, %rdi")
    e("    subq $128, %rcx")
    e(f"    cmpq $128, %rcx")
    e(f"    jae .Lgcm_loop_{lbl}")

    e(f".Lgcm_flush_{lbl}:")
    e(f"    testq %r15, %r15")
    e(f"    jz .Lgcm_done_{lbl}")
    emit_ghash8_from(e, "r15", "r12", "r13", f"fl_{lbl}")
    e(f".Lgcm_done_{lbl}:")
    _ = win


def main() -> None:
    out: list[str] = []
    e = out.append

    e("/* cryptolib AES-NI CTR/GCM bulk (self-authored, CTR||GHASH+Karatsuba) */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".arch generic64")
    e(".arch .aes")
    e(".arch .sse4.1")
    e(".arch .ssse3")
    e(".arch .pclmul")
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e('.section .rdata,"dr"')
    e("#else")
    e(".section .rodata")
    e("#endif")
    e(".p2align 4")
    e("AESNI_BSWAP:")
    e("    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0")
    e(".text")
    e(".p2align 5")

    # ---- Win64 ----
    e("#if defined(_WIN64) || defined(__CYGWIN__)")

    # CTR：stack=176；GCM：stack=320（H 表+Y）
    # 入栈后第 5/6 参：40+56+stack → CTR 于 272/280，GCM 于 416/424
    e(".globl cl_aesni_ctr32_xor8")
    e(".def cl_aesni_ctr32_xor8; .scl 2; .type 32; .endef")
    e("cl_aesni_ctr32_xor8:")
    emit_win_save(e, 176)
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq 272(%rsp), %rdi")
    e("    movq %r8, %r10")
    e("    movq %r9, %r11")
    e("    movq $8, %r12")
    emit_ctr_bulk(e, "ctr32w8", ctr32=True, win=True)
    emit_win_restore(e, 176)

    e(".globl cl_aesni_ctr32_xor_n")
    e(".def cl_aesni_ctr32_xor_n; .scl 2; .type 32; .endef")
    e("cl_aesni_ctr32_xor_n:")
    emit_win_save(e, 176)
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq %r8, %r10")
    e("    movq %r9, %r11")
    e("    movq 272(%rsp), %rdi")
    e("    movq 280(%rsp), %r12")
    emit_ctr_bulk(e, "ctr32wn", ctr32=True, win=True)
    emit_win_restore(e, 176)

    e(".globl cl_aesni_ctr_xor8")
    e(".def cl_aesni_ctr_xor8; .scl 2; .type 32; .endef")
    e("cl_aesni_ctr_xor8:")
    emit_win_save(e, 176)
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq 272(%rsp), %rdi")
    e("    movq %r8, %r10")
    e("    movq %r9, %r11")
    e("    movq $8, %r12")
    emit_ctr_bulk(e, "ctrw8", ctr32=False, win=True)
    emit_win_restore(e, 176)

    e(".globl cl_aesni_ctr_xor_n")
    e(".def cl_aesni_ctr_xor_n; .scl 2; .type 32; .endef")
    e("cl_aesni_ctr_xor_n:")
    emit_win_save(e, 176)
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq %r8, %r10")
    e("    movq %r9, %r11")
    e("    movq 272(%rsp), %rdi")
    e("    movq 280(%rsp), %r12")
    emit_ctr_bulk(e, "ctrwn", ctr32=False, win=True)
    emit_win_restore(e, 176)

    e(".globl cl_aesni_gcm_crypt8")
    e(".def cl_aesni_gcm_crypt8; .scl 2; .type 32; .endef")
    e("cl_aesni_gcm_crypt8:")
    emit_win_save(e, 320)
    e("    movq %rcx, %r15")
    e("    cmpq $0, 80(%r15)")
    e("    jne 1f")
    e("    movq $128, 80(%r15)")
    e("1:")
    emit_gcm_bulk(e, "gcmw", win=True)
    emit_win_restore(e, 320)

    # ---- SysV ----
    e("#else")
    for name, ctr32, fixed8 in [
        ("cl_aesni_ctr32_xor8", True, True),
        ("cl_aesni_ctr32_xor_n", True, False),
        ("cl_aesni_ctr_xor8", False, True),
        ("cl_aesni_ctr_xor_n", False, False),
    ]:
        e(f".globl {name}")
        e(f".type {name}, @function")
        e(f"{name}:")
        e("    pushq %rbx")
        e("    pushq %r12")
        e("    pushq %r13")
        e("    pushq %r14")
        e("    pushq %r15")
        e("    movl %esi, %ebx")
        e("    movq %rdi, %rsi")
        e("    movq %rdx, %r10")
        e("    movq %rcx, %r11")
        e("    movq %r8, %rdi")
        if fixed8:
            e("    movq $8, %r12")
        else:
            e("    movq %r9, %r12")
        emit_ctr_bulk(e, name.replace("cl_aesni_", ""), ctr32=ctr32, win=False)
        e("    popq %r15")
        e("    popq %r14")
        e("    popq %r13")
        e("    popq %r12")
        e("    popq %rbx")
        e("    ret")

    e(".globl cl_aesni_gcm_crypt8")
    e(".type cl_aesni_gcm_crypt8, @function")
    e("cl_aesni_gcm_crypt8:")
    e("    pushq %rbx")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    e("    subq $320, %rsp")
    e("    movq %rdi, %r15")
    e("    cmpq $0, 80(%r15)")
    e("    jne 1f")
    e("    movq $128, 80(%r15)")
    e("1:")
    emit_gcm_bulk(e, "gcms", win=False)
    e("    addq $320, %rsp")
    e("    popq %r15")
    e("    popq %r14")
    e("    popq %r13")
    e("    popq %r12")
    e("    popq %rbx")
    e("    ret")

    e("#endif")
    e("#endif")
    e("#endif")

    path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "symmetric"
        / "aesni_ctr_gcm_x64.S"
    )
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
