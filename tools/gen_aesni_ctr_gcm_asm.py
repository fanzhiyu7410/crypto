#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate AES-NI CTR / CTR32 / GCM crypt8 assembly (self-authored)."""
from pathlib import Path


def emit_prologue_win(e, label: str, comment: str) -> None:
    e(f".globl {label}")
    e(f".def {label}; .scl 2; .type 32; .endef")
    e(f"{label}:")
    e(f"    /* {comment} */")
    e("    pushq %rbx")
    e("    pushq %rsi")
    e("    pushq %rdi")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    e("    subq $176, %rsp")
    for i, reg in enumerate(
        ["xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"]
    ):
        e(f"    movdqa %{reg}, {i * 16}(%rsp)")


def emit_epilogue_win(e) -> None:
    for i, reg in enumerate(
        ["xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"]
    ):
        e(f"    movdqa {i * 16}(%rsp), %{reg}")
    e("    addq $176, %rsp")
    for r in ["r15", "r14", "r13", "r12", "rdi", "rsi", "rbx"]:
        e(f"    popq %{r}")
    e("    ret")


def emit_aesenc8(e, rk_reg: str, rounds_reg: str, lbl: str) -> None:
    e(f"    movdqu (%{rk_reg}), %xmm8")
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    e(f"    movl $1, %edx")
    e(f".Lenc_{lbl}:")
    e(f"    cmpl %{rounds_reg}, %edx")
    e(f"    jge .Lenc_last_{lbl}")
    e("    movslq %edx, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk_reg},%rax), %xmm8")
    for i in range(8):
        e(f"    aesenc %xmm8, %xmm{i}")
    e("    addl $1, %edx")
    e(f"    jmp .Lenc_{lbl}")
    e(f".Lenc_last_{lbl}:")
    e(f"    movslq %{rounds_reg}, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk_reg},%rax), %xmm8")
    for i in range(8):
        e(f"    aesenclast %xmm8, %xmm{i}")


def emit_xor_store8(e, in_reg: str, out_reg: str) -> None:
    for i in range(8):
        e(f"    movdqu {i * 16}(%{in_reg}), %xmm8")
        e(f"    pxor %xmm8, %xmm{i}")
        e(f"    movdqu %xmm{i}, {i * 16}(%{out_reg})")


def emit_ctr32_body(e, counter_reg: str, in_reg: str, out_reg: str, rk_reg: str, rounds_reg: str, lbl: str) -> None:
    e(f"    movdqu (%{counter_reg}), %xmm15")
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
    e(f"    movdqu %xmm15, (%{counter_reg})")
    emit_aesenc8(e, rk_reg, rounds_reg, lbl)
    emit_xor_store8(e, in_reg, out_reg)


def emit_ctr_full_body(e, counter_reg: str, in_reg: str, out_reg: str, rk_reg: str, rounds_reg: str, lbl: str) -> None:
    """Full 128-bit BE counter: use current, then +1 for next (cipher CTR)."""
    e(f"    movdqu (%{counter_reg}), %xmm15")
    e(f"    leaq AESNI_BSWAP(%rip), %rax")
    e("    movdqa (%rax), %xmm14")  # bswap mask
    for i in range(8):
        e(f"    movdqa %xmm15, %xmm{i}")
        # BE +1 via byte-swap to LE, add1 with carry, swap back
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
    e(f"    movdqu %xmm15, (%{counter_reg})")
    emit_aesenc8(e, rk_reg, rounds_reg, lbl)
    emit_xor_store8(e, in_reg, out_reg)


def emit_ghash_prod(e, a: str, b: str, lo_acc: str, hi_acc: str, t0="xmm10", t1="xmm11", t2="xmm12", t3="xmm13") -> None:
    """Accumulate clmul product of a*b into lo_acc/hi_acc (256-bit)."""
    e(f"    movdqa %{a}, %{t0}")
    e(f"    pclmulqdq $0x00, %{b}, %{t0}")  # t0 = a.l * b.l
    e(f"    movdqa %{a}, %{t1}")
    e(f"    pclmulqdq $0x11, %{b}, %{t1}")  # t1 = a.h * b.h
    e(f"    movdqa %{a}, %{t2}")
    e(f"    pclmulqdq $0x10, %{b}, %{t2}")
    e(f"    movdqa %{a}, %{t3}")
    e(f"    pclmulqdq $0x01, %{b}, %{t3}")
    e(f"    pxor %{t3}, %{t2}")
    e(f"    movdqa %{t2}, %{t3}")
    e(f"    pslldq $8, %{t3}")
    e(f"    psrldq $8, %{t2}")
    e(f"    pxor %{t3}, %{t0}")
    e(f"    pxor %{t2}, %{t1}")
    e(f"    pxor %{t0}, %{lo_acc}")
    e(f"    pxor %{t1}, %{hi_acc}")


def emit_ghash_reduce(e, lo: str, hi: str, out: str) -> None:
    """Reduce 256-bit (lo,hi) with <<1 and poly; result in out."""
    # reuse temps xmm10-13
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
    e(f"    pxor %xmm10, %xmm11")
    e(f"    movdqa %xmm11, %{out}")


def main() -> None:
    out: list[str] = []
    e = out.append

    e("/* cryptolib AES-NI CTR32 / CTR / GCM crypt8 (self-authored) */")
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

    # ========== CTR32 ==========
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    emit_prologue_win(e, "cl_aesni_ctr32_xor8", "rcx=rk edx=rounds r8=ctr r9=in stack=out")
    # 7 pushes=56; sub$176; entry+40 -> 40+56+176=272
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq 272(%rsp), %rdi")
    e("    movq %r8, %r10")
    e("    movq %r9, %r11")
    emit_ctr32_body(e, "r10", "r11", "rdi", "rsi", "ebx", "ctr32w")
    emit_epilogue_win(e)

    emit_prologue_win(e, "cl_aesni_ctr_xor8", "rcx=rk edx=rounds r8=ctr r9=in stack=out")
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq 272(%rsp), %rdi")
    e("    movq %r8, %r10")
    e("    movq %r9, %r11")
    emit_ctr_full_body(e, "r10", "r11", "rdi", "rsi", "ebx", "ctrw")
    emit_epilogue_win(e)

    emit_prologue_win(e, "cl_aesni_gcm_crypt8", "rcx=ClAesGcmBlk8*")
    e("    movq %rcx, %r15")
    e("    movq 0(%r15), %rsi")       # rk
    e("    movl 64(%r15), %ebx")      # rounds at offset - need match struct!
    # Struct layout carefully defined in C header
    e("    movq 8(%r15), %r11")       # in
    e("    movq 16(%r15), %rdi")      # out
    e("    movq 24(%r15), %r10")      # counter
    e("    movq 32(%r15), %r12")      # y_hi*
    e("    movq 40(%r15), %r13")      # y_lo*
    e("    movq 48(%r15), %r8")       # pow_hi*
    e("    movq 56(%r15), %r9")       # pow_lo*
    e("    movl 68(%r15), %r14d")     # encrypt
    emit_ctr32_body(e, "r10", "r11", "rdi", "rsi", "ebx", "gcmw")
    # hash input: encrypt? out : in
    e("    testl %r14d, %r14d")
    e("    jz 1f")
    e("    movq %rdi, %r11")  # hash out
    e("    jmp 2f")
    e("1:")
    e("    movq 8(%r15), %r11")  # hash in
    e("2:")
    # load Y
    e("    movq (%r12), %rax")
    e("    movq (%r13), %rdx")
    e("    movq %rdx, %xmm0")
    e("    pinsrq $1, %rax, %xmm0")  # y = set_epi64x(hi, lo) => lo in low
    # Actually set_epi64x(hi,lo) puts lo in low qword - movq lo, pinsrq hi. Good.
    # Wait we did movq y_lo into xmm0 low, pinsrq y_hi - yes.
    e("    leaq AESNI_BSWAP(%rip), %rax")
    e("    movdqa (%rax), %xmm15")
    # Load X0..X7 with bswap, accumulate
    e("    pxor %xmm1, %xmm1")  # lo acc
    e("    pxor %xmm2, %xmm2")  # hi acc
    # X0 ^= Y first for (Y⊕X0)*H^8
    e("    movdqu 0(%r11), %xmm3")
    e("    pshufb %xmm15, %xmm3")
    e("    pxor %xmm0, %xmm3")
    # load H^8 = pow[7]
    e("    movq 56(%r8), %rax")   # pow_hi[7]
    e("    movq 56(%r9), %rdx")   # pow_lo[7]
    e("    movq %rdx, %xmm4")
    e("    pinsrq $1, %rax, %xmm4")
    emit_ghash_prod(e, "xmm3", "xmm4", "xmm1", "xmm2")
    for idx, pow_i in enumerate([6, 5, 4, 3, 2, 1, 0]):
        off = (idx + 1) * 16
        e(f"    movdqu {off}(%r11), %xmm3")
        e("    pshufb %xmm15, %xmm3")
        e(f"    movq {pow_i * 8}(%r8), %rax")
        e(f"    movq {pow_i * 8}(%r9), %rdx")
        e("    movq %rdx, %xmm4")
        e("    pinsrq $1, %rax, %xmm4")
        emit_ghash_prod(e, "xmm3", "xmm4", "xmm1", "xmm2")
    emit_ghash_reduce(e, "xmm1", "xmm2", "xmm0")
    e("    movq %xmm0, %rdx")
    e("    pextrq $1, %xmm0, %rax")
    e("    movq %rax, (%r12)")
    e("    movq %rdx, (%r13)")
    emit_epilogue_win(e)

    # ========== SysV ==========
    e("#else")
    e(".globl cl_aesni_ctr32_xor8")
    e(".type cl_aesni_ctr32_xor8, @function")
    e("cl_aesni_ctr32_xor8:")
    e("    /* rdi=rk esi=rounds rdx=ctr rcx=in r8=out */")
    e("    pushq %rbx")
    e("    movq %rdi, %r10")
    e("    movl %esi, %ebx")
    e("    movq %rdx, %r11")
    e("    /* rcx=in r8=out */")
    emit_ctr32_body(e, "r11", "rcx", "r8", "r10", "ebx", "ctr32s")
    e("    popq %rbx")
    e("    ret")

    e(".globl cl_aesni_ctr_xor8")
    e(".type cl_aesni_ctr_xor8, @function")
    e("cl_aesni_ctr_xor8:")
    e("    pushq %rbx")
    e("    movq %rdi, %r10")
    e("    movl %esi, %ebx")
    e("    movq %rdx, %r11")
    emit_ctr_full_body(e, "r11", "rcx", "r8", "r10", "ebx", "ctrs")
    e("    popq %rbx")
    e("    ret")

    e(".globl cl_aesni_gcm_crypt8")
    e(".type cl_aesni_gcm_crypt8, @function")
    e("cl_aesni_gcm_crypt8:")
    e("    /* rdi=ClAesGcmBlk8* */")
    e("    pushq %rbx")
    e("    pushq %r12")
    e("    pushq %r13")
    e("    pushq %r14")
    e("    pushq %r15")
    e("    movq %rdi, %r15")
    e("    movq 0(%r15), %r10")
    e("    movl 64(%r15), %ebx")
    e("    movq 8(%r15), %rcx")
    e("    movq 16(%r15), %r8")
    e("    movq 24(%r15), %r11")
    e("    movq 32(%r15), %r12")
    e("    movq 40(%r15), %r13")
    e("    movq 48(%r15), %rsi")
    e("    movq 56(%r15), %rdi")
    e("    movl 68(%r15), %r14d")
    emit_ctr32_body(e, "r11", "rcx", "r8", "r10", "ebx", "gcms")
    e("    testl %r14d, %r14d")
    e("    jz 1f")
    e("    movq %r8, %rcx")
    e("    jmp 2f")
    e("1:")
    e("    movq 8(%r15), %rcx")
    e("2:")
    e("    movq (%r12), %rax")
    e("    movq (%r13), %rdx")
    e("    movq %rdx, %xmm0")
    e("    pinsrq $1, %rax, %xmm0")
    e("    leaq AESNI_BSWAP(%rip), %rax")
    e("    movdqa (%rax), %xmm15")
    e("    pxor %xmm1, %xmm1")
    e("    pxor %xmm2, %xmm2")
    e("    movdqu 0(%rcx), %xmm3")
    e("    pshufb %xmm15, %xmm3")
    e("    pxor %xmm0, %xmm3")
    e("    movq 56(%rsi), %rax")
    e("    movq 56(%rdi), %rdx")
    e("    movq %rdx, %xmm4")
    e("    pinsrq $1, %rax, %xmm4")
    emit_ghash_prod(e, "xmm3", "xmm4", "xmm1", "xmm2")
    for idx, pow_i in enumerate([6, 5, 4, 3, 2, 1, 0]):
        off = (idx + 1) * 16
        e(f"    movdqu {off}(%rcx), %xmm3")
        e("    pshufb %xmm15, %xmm3")
        e(f"    movq {pow_i * 8}(%rsi), %rax")
        e(f"    movq {pow_i * 8}(%rdi), %rdx")
        e("    movq %rdx, %xmm4")
        e("    pinsrq $1, %rax, %xmm4")
        emit_ghash_prod(e, "xmm3", "xmm4", "xmm1", "xmm2")
    emit_ghash_reduce(e, "xmm1", "xmm2", "xmm0")
    e("    movq %xmm0, %rdx")
    e("    pextrq $1, %xmm0, %rax")
    e("    movq %rax, (%r12)")
    e("    movq %rdx, (%r13)")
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
