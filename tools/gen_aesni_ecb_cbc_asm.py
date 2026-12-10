#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate AES-NI ECB8 / CBC encrypt / CBC decrypt8 assembly (self-authored)."""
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


def emit_aesdec8(e, rk_reg: str, rounds_reg: str, lbl: str) -> None:
    e(f"    movdqu (%{rk_reg}), %xmm8")
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    e(f"    movl $1, %edx")
    e(f".Ldec_{lbl}:")
    e(f"    cmpl %{rounds_reg}, %edx")
    e(f"    jge .Ldec_last_{lbl}")
    e("    movslq %edx, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk_reg},%rax), %xmm8")
    for i in range(8):
        e(f"    aesdec %xmm8, %xmm{i}")
    e("    addl $1, %edx")
    e(f"    jmp .Ldec_{lbl}")
    e(f".Ldec_last_{lbl}:")
    e(f"    movslq %{rounds_reg}, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk_reg},%rax), %xmm8")
    for i in range(8):
        e(f"    aesdeclast %xmm8, %xmm{i}")


def emit_load8(e, in_reg: str) -> None:
    for i in range(8):
        e(f"    movdqu {i * 16}(%{in_reg}), %xmm{i}")


def emit_store8(e, out_reg: str) -> None:
    for i in range(8):
        e(f"    movdqu %xmm{i}, {i * 16}(%{out_reg})")


def emit_ecb_enc_body(e, in_reg: str, out_reg: str, rk_reg: str, rounds_reg: str, lbl: str) -> None:
    emit_load8(e, in_reg)
    emit_aesenc8(e, rk_reg, rounds_reg, lbl)
    emit_store8(e, out_reg)


def emit_ecb_dec_body(e, in_reg: str, out_reg: str, rk_reg: str, rounds_reg: str, lbl: str) -> None:
    emit_load8(e, in_reg)
    emit_aesdec8(e, rk_reg, rounds_reg, lbl)
    emit_store8(e, out_reg)


def emit_cbc_enc_body(e, iv_reg: str, in_reg: str, out_reg: str, rk_reg: str,
                      rounds_reg: str, n_reg: str, lbl: str) -> None:
    """Serial CBC encrypt; nblocks in n_reg (64-bit), updates iv."""
    e(f"    testq %{n_reg}, %{n_reg}")
    e(f"    jz .Lcbc_enc_done_{lbl}")
    e(f"    movdqu (%{iv_reg}), %xmm0")
    e(f".Lcbc_enc_loop_{lbl}:")
    e(f"    movdqu (%{in_reg}), %xmm1")
    e("    pxor %xmm0, %xmm1")
    e(f"    movdqu (%{rk_reg}), %xmm8")
    e("    pxor %xmm8, %xmm1")
    e("    movl $1, %edx")
    e(f".Lcbc_enc_r_{lbl}:")
    e(f"    cmpl %{rounds_reg}, %edx")
    e(f"    jge .Lcbc_enc_last_{lbl}")
    e("    movslq %edx, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk_reg},%rax), %xmm8")
    e("    aesenc %xmm8, %xmm1")
    e("    addl $1, %edx")
    e(f"    jmp .Lcbc_enc_r_{lbl}")
    e(f".Lcbc_enc_last_{lbl}:")
    e(f"    movslq %{rounds_reg}, %rax")
    e("    shlq $4, %rax")
    e(f"    movdqu (%{rk_reg},%rax), %xmm8")
    e("    aesenclast %xmm8, %xmm1")
    e(f"    movdqu %xmm1, (%{out_reg})")
    e("    movdqa %xmm1, %xmm0")
    e(f"    addq $16, %{in_reg}")
    e(f"    addq $16, %{out_reg}")
    e(f"    subq $1, %{n_reg}")
    e(f"    jnz .Lcbc_enc_loop_{lbl}")
    e(f"    movdqu %xmm0, (%{iv_reg})")
    e(f".Lcbc_enc_done_{lbl}:")


def emit_cbc_dec8_body(e, iv_reg: str, in_reg: str, out_reg: str, rk_reg: str,
                       rounds_reg: str, lbl: str) -> None:
    """Decrypt 8 blocks then XOR with IV||CT0..CT6; store last CT into iv.

    CT spilled to stack so in==out in-place decrypt stays correct.
    """
    e("    subq $128, %rsp")
    for i in range(8):
        e(f"    movdqu {i * 16}(%{in_reg}), %xmm{i}")
        e(f"    movdqu %xmm{i}, {i * 16}(%rsp)")
    emit_aesdec8(e, rk_reg, rounds_reg, lbl)
    e(f"    movdqu (%{iv_reg}), %xmm8")
    e("    pxor %xmm8, %xmm0")
    for i in range(1, 8):
        e(f"    movdqu {(i - 1) * 16}(%rsp), %xmm8")
        e(f"    pxor %xmm8, %xmm{i}")
    emit_store8(e, out_reg)
    e("    movdqu 112(%rsp), %xmm8")
    e(f"    movdqu %xmm8, (%{iv_reg})")
    e("    addq $128, %rsp")


def main() -> None:
    out: list[str] = []
    e = out.append

    e("/* cryptolib AES-NI ECB8 / CBC (self-authored) */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".arch generic64")
    e(".arch .aes")
    e(".text")
    e(".p2align 5")

    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    # ---- ECB enc8: rcx=rk edx=rounds r8=in r9=out ----
    emit_prologue_win(e, "cl_aesni_ecb_encrypt8", "rcx=rk edx=rounds r8=in r9=out")
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq %r8, %r10")
    e("    movq %r9, %rdi")
    emit_ecb_enc_body(e, "r10", "rdi", "rsi", "ebx", "ecbew")
    emit_epilogue_win(e)

    emit_prologue_win(e, "cl_aesni_ecb_decrypt8", "rcx=rk_dec edx=rounds r8=in r9=out")
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq %r8, %r10")
    e("    movq %r9, %rdi")
    emit_ecb_dec_body(e, "r10", "rdi", "rsi", "ebx", "ecbdw")
    emit_epilogue_win(e)

    # CBC enc: rcx=rk edx=rounds r8=iv r9=in  stack:out,nblocks
    # 7 pushes=56 +176 → out@272 nblocks@280
    emit_prologue_win(
        e, "cl_aesni_cbc_encrypt",
        "rcx=rk edx=rounds r8=iv r9=in stack=out,nblocks")
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq %r8, %r12")
    e("    movq %r9, %r10")
    e("    movq 272(%rsp), %rdi")
    e("    movq 280(%rsp), %r11")
    emit_cbc_enc_body(e, "r12", "r10", "rdi", "rsi", "ebx", "r11", "cbcw")
    emit_epilogue_win(e)

    # CBC dec8: rcx=rk_dec edx=rounds r8=iv r9=in stack=out
    emit_prologue_win(
        e, "cl_aesni_cbc_decrypt8",
        "rcx=rk_dec edx=rounds r8=iv r9=in stack=out")
    e("    movq %rcx, %rsi")
    e("    movl %edx, %ebx")
    e("    movq %r8, %r12")
    e("    movq %r9, %r10")
    e("    movq 272(%rsp), %rdi")
    emit_cbc_dec8_body(e, "r12", "r10", "rdi", "rsi", "ebx", "cbcdw")
    emit_epilogue_win(e)

    e("#else")
    # SysV: rdi rsi rdx rcx r8 r9
    e(".globl cl_aesni_ecb_encrypt8")
    e(".type cl_aesni_ecb_encrypt8, @function")
    e("cl_aesni_ecb_encrypt8:")
    e("    /* rdi=rk esi=rounds rdx=in rcx=out */")
    e("    pushq %rbx")
    e("    movl %esi, %ebx")
    e("    movq %rdi, %r10")
    emit_ecb_enc_body(e, "rdx", "rcx", "r10", "ebx", "ecbes")
    e("    popq %rbx")
    e("    ret")

    e(".globl cl_aesni_ecb_decrypt8")
    e(".type cl_aesni_ecb_decrypt8, @function")
    e("cl_aesni_ecb_decrypt8:")
    e("    pushq %rbx")
    e("    movl %esi, %ebx")
    e("    movq %rdi, %r10")
    emit_ecb_dec_body(e, "rdx", "rcx", "r10", "ebx", "ecbds")
    e("    popq %rbx")
    e("    ret")

    e(".globl cl_aesni_cbc_encrypt")
    e(".type cl_aesni_cbc_encrypt, @function")
    e("cl_aesni_cbc_encrypt:")
    e("    /* rdi=rk esi=rounds rdx=iv rcx=in r8=out r9=nblocks */")
    e("    pushq %rbx")
    e("    pushq %r12")
    e("    movl %esi, %ebx")
    e("    movq %rdi, %r10")
    e("    movq %rdx, %r12")
    e("    movq %rcx, %r11")
    e("    movq %r8, %rcx")
    e("    movq %r9, %r8")
    emit_cbc_enc_body(e, "r12", "r11", "rcx", "r10", "ebx", "r8", "cbcs")
    e("    popq %r12")
    e("    popq %rbx")
    e("    ret")

    e(".globl cl_aesni_cbc_decrypt8")
    e(".type cl_aesni_cbc_decrypt8, @function")
    e("cl_aesni_cbc_decrypt8:")
    e("    /* rdi=rk_dec esi=rounds rdx=iv rcx=in r8=out */")
    e("    pushq %rbx")
    e("    pushq %r12")
    e("    movl %esi, %ebx")
    e("    movq %rdi, %r10")
    e("    movq %rdx, %r12")
    e("    movq %rcx, %r11")
    e("    movq %r8, %rcx")
    emit_cbc_dec8_body(e, "r12", "r11", "rcx", "r10", "ebx", "cbcds")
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
        / "aesni_ecb_cbc_x64.S"
    )
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
