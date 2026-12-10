#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generate AES-NI CTR32 8-way xor assembly (self-authored)."""
from pathlib import Path


def main() -> None:
    out: list[str] = []
    e = out.append

    e("/* cryptolib AES-NI CTR32 8-way xor (self-authored) */")
    e("/* void cl_aesni_ctr32_xor8(const uint8_t *rk, int rounds,")
    e(" *                          uint8_t counter[16],")
    e(" *                          const uint8_t *in, uint8_t *out); */")
    e("#if defined(__x86_64__) || defined(_M_X64)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".arch generic64")
    e(".arch .aes")
    e(".arch .sse4.1")
    e(".text")
    e(".p2align 5")

    # ---- Win64 ----
    e("#if defined(_WIN64) || defined(__CYGWIN__)")
    e(".globl cl_aesni_ctr32_xor8")
    e(".def cl_aesni_ctr32_xor8; .scl 2; .type 32; .endef")
    e("cl_aesni_ctr32_xor8:")
    e("    /* rcx=rk edx=rounds r8=counter r9=in 40(rsp)=out */")
    e("    pushq %rbx")
    e("    pushq %rsi")
    e("    pushq %rdi")
    e("    subq $160, %rsp")
    for i, reg in enumerate(
        ["xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"]
    ):
        e(f"    movdqa %{reg}, {i * 16}(%rsp)")
    e("    movq %rcx, %rsi")  # rk
    e("    movl %edx, %ebx")  # rounds
    # 5th arg out: entry+40; +3 pushes(+24) + sub$160 => 224
    e("    movq 224(%rsp), %rdi")  # out
    e("    movq %r8, %r10")  # counter ptr (r8 may be needed)
    e("    movdqu (%r10), %xmm15")  # base counter
    e("    pextrd $3, %xmm15, %eax")
    e("    bswapl %eax")  # integer counter
    for i in range(8):
        e(f"    movdqa %xmm15, %xmm{i}")
        e("    addl $1, %eax")
        e("    movl %eax, %edx")
        e("    bswapl %edx")
        e(f"    pinsrd $3, %edx, %xmm{i}")
    e("    movl %eax, %edx")
    e("    bswapl %edx")
    e("    pinsrd $3, %edx, %xmm15")
    e("    movdqu %xmm15, (%r10)")  # write back counter

    e("    movdqu (%rsi), %xmm8")  # rk0
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    e("    movl $1, %edx")
    e(".Lenc_win:")
    e("    cmpl %ebx, %edx")
    e("    jge .Lenc_last_win")
    e("    movslq %edx, %rax")
    e("    shlq $4, %rax")
    e("    movdqu (%rsi,%rax), %xmm8")
    for i in range(8):
        e(f"    aesenc %xmm8, %xmm{i}")
    e("    addl $1, %edx")
    e("    jmp .Lenc_win")
    e(".Lenc_last_win:")
    e("    movslq %ebx, %rax")
    e("    shlq $4, %rax")
    e("    movdqu (%rsi,%rax), %xmm8")
    for i in range(8):
        e(f"    aesenclast %xmm8, %xmm{i}")
    e("    /* xor with input and store */")
    for i in range(8):
        e(f"    movdqu {i * 16}(%r9), %xmm8")
        e(f"    pxor %xmm8, %xmm{i}")
        e(f"    movdqu %xmm{i}, {i * 16}(%rdi)")
    for i, reg in enumerate(
        ["xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15"]
    ):
        e(f"    movdqa {i * 16}(%rsp), %{reg}")
    e("    addq $160, %rsp")
    e("    popq %rdi")
    e("    popq %rsi")
    e("    popq %rbx")
    e("    ret")

    # ---- SysV ----
    e("#else")
    e(".globl cl_aesni_ctr32_xor8")
    e(".type cl_aesni_ctr32_xor8, @function")
    e("cl_aesni_ctr32_xor8:")
    e("    /* rdi=rk esi=rounds rdx=counter rcx=in r8=out */")
    e("    pushq %rbx")
    e("    movq %rdi, %r10")  # rk
    e("    movl %esi, %ebx")
    e("    movq %rdx, %r11")  # counter
    e("    movdqu (%r11), %xmm15")
    e("    pextrd $3, %xmm15, %eax")
    e("    bswapl %eax")
    for i in range(8):
        e(f"    movdqa %xmm15, %xmm{i}")
        e("    addl $1, %eax")
        e("    movl %eax, %edx")
        e("    bswapl %edx")
        e(f"    pinsrd $3, %edx, %xmm{i}")
    e("    bswapl %eax")
    e("    pinsrd $3, %eax, %xmm15")
    e("    movdqu %xmm15, (%r11)")
    e("    movdqu (%r10), %xmm8")
    for i in range(8):
        e(f"    pxor %xmm8, %xmm{i}")
    e("    movl $1, %edx")
    e(".Lenc_sys:")
    e("    cmpl %ebx, %edx")
    e("    jge .Lenc_last_sys")
    e("    movslq %edx, %rax")
    e("    shlq $4, %rax")
    e("    movdqu (%r10,%rax), %xmm8")
    for i in range(8):
        e(f"    aesenc %xmm8, %xmm{i}")
    e("    addl $1, %edx")
    e("    jmp .Lenc_sys")
    e(".Lenc_last_sys:")
    e("    movslq %ebx, %rax")
    e("    shlq $4, %rax")
    e("    movdqu (%r10,%rax), %xmm8")
    for i in range(8):
        e(f"    aesenclast %xmm8, %xmm{i}")
    for i in range(8):
        e(f"    movdqu {i * 16}(%rcx), %xmm8")
        e(f"    pxor %xmm8, %xmm{i}")
        e(f"    movdqu %xmm{i}, {i * 16}(%r8)")
    e("    popq %rbx")
    e("    ret")
    e("#endif")
    e("#endif")
    e("#endif")

    path = Path(__file__).resolve().parents[1] / "src" / "symmetric" / "aesni_ctr32_x64.S"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {path} ({len(out)} lines)")


if __name__ == "__main__":
    main()
