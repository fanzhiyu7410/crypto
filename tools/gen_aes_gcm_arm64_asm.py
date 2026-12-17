#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
aarch64 AES-GCM 融合汇编：256B = 2×AES8 + GHASH16（与串行同聚合粒度）.
正确基线；M4 上仍略慢于串行，默认由 C 侧门控关闭。
"""
from pathlib import Path


def emit_aese8_mc(e):
    for i in range(8):
        e(f"    aese    v{i}.16b, v28.16b")
        e(f"    aesmc   v{i}.16b, v{i}.16b")


def emit_aese8_last(e):
    for i in range(8):
        e(f"    aese    v{i}.16b, v28.16b")


def emit_aes_unrolled(e, nr: int):
    for r in range(nr - 1):
        e(f"    ldr     q28, [x19, #{r * 16}]")
        emit_aese8_mc(e)
    e(f"    ldr     q28, [x19, #{(nr - 1) * 16}]")
    emit_aese8_last(e)
    e(f"    ldr     q28, [x19, #{nr * 16}]")
    for i in range(8):
        e(f"    eor     v{i}.16b, v{i}.16b, v28.16b")


def emit_pmull4_acc(e):
    e("    pmull   v28.1q, v14.1d, v15.1d")
    e("    pmull2  v29.1q, v14.2d, v15.2d")
    e("    ext     v30.16b, v15.16b, v15.16b, #8")
    e("    pmull   v30.1q, v14.1d, v30.1d")
    e("    ext     v31.16b, v14.16b, v14.16b, #8")
    e("    pmull   v31.1q, v31.1d, v15.1d")
    e("    eor     v30.16b, v30.16b, v31.16b")
    e("    movi    v31.16b, #0")
    e("    ext     v31.16b, v31.16b, v30.16b, #8")
    e("    eor     v28.16b, v28.16b, v31.16b")
    e("    movi    v31.16b, #0")
    e("    ext     v30.16b, v30.16b, v31.16b, #8")
    e("    eor     v29.16b, v29.16b, v30.16b")
    e("    eor     v26.16b, v26.16b, v28.16b")
    e("    eor     v27.16b, v27.16b, v29.16b")


def emit_reduce_to_y(e):
    e("    ushr    v28.4s, v26.4s, #31")
    e("    ushr    v29.4s, v27.4s, #31")
    e("    shl     v26.4s, v26.4s, #1")
    e("    shl     v27.4s, v27.4s, #1")
    e("    movi    v31.16b, #0")
    e("    ext     v30.16b, v31.16b, v28.16b, #12")
    e("    ext     v29.16b, v31.16b, v29.16b, #12")
    e("    ext     v28.16b, v28.16b, v31.16b, #12")
    e("    orr     v29.16b, v29.16b, v28.16b")
    e("    orr     v26.16b, v26.16b, v30.16b")
    e("    orr     v27.16b, v27.16b, v29.16b")
    e("    shl     v28.4s, v26.4s, #31")
    e("    shl     v29.4s, v26.4s, #30")
    e("    shl     v30.4s, v26.4s, #25")
    e("#if defined(__APPLE__)")
    e("    eor3    v28.16b, v28.16b, v29.16b, v30.16b")
    e("#else")
    e("    eor     v28.16b, v28.16b, v29.16b")
    e("    eor     v28.16b, v28.16b, v30.16b")
    e("#endif")
    e("    movi    v31.16b, #0")
    e("    ext     v29.16b, v28.16b, v31.16b, #4")
    e("    ext     v28.16b, v31.16b, v28.16b, #4")
    e("    eor     v26.16b, v26.16b, v28.16b")
    e("    ushr    v28.4s, v26.4s, #1")
    e("    ushr    v30.4s, v26.4s, #2")
    e("    ushr    v31.4s, v26.4s, #7")
    e("#if defined(__APPLE__)")
    e("    eor3    v28.16b, v28.16b, v30.16b, v31.16b")
    e("#else")
    e("    eor     v28.16b, v28.16b, v30.16b")
    e("    eor     v28.16b, v28.16b, v31.16b")
    e("#endif")
    e("    eor     v28.16b, v28.16b, v29.16b")
    e("    eor     v26.16b, v26.16b, v28.16b")
    e("    eor     v24.16b, v27.16b, v26.16b")


def emit_ctr_fill8(e):
    e("    ld1     {v28.16b}, [x22]")
    e("    rev32   v28.16b, v28.16b")
    e("    movi    v29.4s, #0")
    e("    mov     w8, #1")
    e("    mov     v29.s[3], w8")
    for i in range(8):
        e("    add     v28.4s, v28.4s, v29.4s")
        e(f"    rev32   v{i}.16b, v28.16b")
    e("    rev32   v28.16b, v28.16b")
    e("    st1     {v28.16b}, [x22]")


def emit_aes_dispatch(e, tag: str):
    e("    cmp     w26, #10")
    e(f"    b.eq    .La10_{tag}")
    e("    cmp     w26, #14")
    e(f"    b.eq    .La14_{tag}")
    e("    mov     w8, #0")
    e(f".Lagen_{tag}:")
    e("    ldr     q28, [x19, x8, lsl #4]")
    e("    add     w8, w8, #1")
    e("    cmp     w8, w26")
    e(f"    b.eq    .Lagen_last_{tag}")
    emit_aese8_mc(e)
    e(f"    b       .Lagen_{tag}")
    e(f".Lagen_last_{tag}:")
    emit_aese8_last(e)
    e("    ldr     q28, [x19, x8, lsl #4]")
    for i in range(8):
        e(f"    eor     v{i}.16b, v{i}.16b, v28.16b")
    e(f"    b       .Laes_done_{tag}")
    e(f".La10_{tag}:")
    emit_aes_unrolled(e, 10)
    e(f"    b       .Laes_done_{tag}")
    e(f".La14_{tag}:")
    emit_aes_unrolled(e, 14)
    e(f".Laes_done_{tag}:")


def emit_xor_store8(e, tag: str):
    e("    cbnz    w27, 1f")
    for i in range(8):
        e(f"    ld1     {{v28.16b}}, [x20], #16")
        e(f"    eor     v29.16b, v{i}.16b, v28.16b")
        e("    st1     {v29.16b}, [x21], #16")
    e(f"    b       .Lxor_done_{tag}")
    e("1:")
    for i in range(8):
        e(f"    ld1     {{v28.16b}}, [x20], #16")
        e(f"    eor     v{i}.16b, v{i}.16b, v28.16b")
        e(f"    st1     {{v{i}.16b}}, [x21], #16")
    e(f".Lxor_done_{tag}:")


def emit_ctr_xor8(e, tag: str):
    emit_ctr_fill8(e)
    emit_aes_dispatch(e, tag)
    emit_xor_store8(e, tag)


def emit_ghash_n(e, n: int, src="x28"):
    e("    movi    v26.16b, #0")
    e("    movi    v27.16b, #0")
    for bi in range(n):
        hoff = (n - 1 - bi) * 16
        e(f"    ldr     q14, [{src}, #{bi * 16}]")
        e("    tbl     v14.16b, {v14.16b}, v25.16b")
        if bi == 0:
            e("    eor     v14.16b, v14.16b, v24.16b")
        e(f"    ldr     q15, [x17, #{hoff}]")
        emit_pmull4_acc(e)
    emit_reduce_to_y(e)


def main() -> None:
    out: list[str] = []
    e = out.append
    e("/* cryptolib aarch64 AES-GCM fused 256B (self-authored) */")
    e("/* Generated by tools/gen_aes_gcm_arm64_asm.py — do not edit by hand. */")
    e("#if defined(__aarch64__)")
    e("#if defined(__GNUC__) || defined(__clang__)")
    e(".text")
    e("#if defined(__APPLE__)")
    e(".arch armv8.2-a+crypto+sha3")
    e("#define CL_ASM_SYM(name) _##name")
    e("#else")
    e(".arch armv8-a+crypto")
    e("#define CL_ASM_SYM(name) name")
    e("#endif")
    e("#if defined(__APPLE__)")
    e(".section __TEXT,__const")
    e("#else")
    e(".section .rodata")
    e("#endif")
    e(".align 4")
    e(".Lbswap_idx:")
    e("    .byte 15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,0")
    e(".text")
    e(".align 4")
    e(".globl CL_ASM_SYM(cl_aes_gcm_arm64_crypt8)")
    e("#if !defined(__APPLE__)")
    e(".type cl_aes_gcm_arm64_crypt8, %function")
    e("#endif")
    e("CL_ASM_SYM(cl_aes_gcm_arm64_crypt8):")
    e("    cbz     x0, .Lret")
    e("    ldr     x1, [x0, #80]")
    e("    cbz     x1, .Lret")
    e("    stp     x29, x30, [sp, #-16]!")
    e("    mov     x29, sp")
    e("    stp     x19, x20, [sp, #-16]!")
    e("    stp     x21, x22, [sp, #-16]!")
    e("    stp     x23, x24, [sp, #-16]!")
    e("    stp     x25, x26, [sp, #-16]!")
    e("    stp     x27, x28, [sp, #-16]!")
    e("    sub     sp, sp, #256")
    e("    mov     x17, sp")
    e("    mov     x15, x0")
    e("    ldr     x19, [x15, #0]")
    e("    ldr     x20, [x15, #8]")
    e("    ldr     x21, [x15, #16]")
    e("    ldr     x22, [x15, #24]")
    e("    ldr     x23, [x15, #32]")
    e("    ldr     x24, [x15, #40]")
    e("    ldr     x9,  [x15, #48]")
    e("    ldr     x10, [x15, #56]")
    e("    ldr     w26, [x15, #64]")
    e("    ldr     w27, [x15, #68]")
    e("    ldr     x25, [x15, #80]")
    e("    and     x25, x25, #~127")
    e("    ldr     x11, [x23]")
    e("    ldr     x12, [x24]")
    e("    fmov    d24, x12")
    e("    fmov    v24.d[1], x11")
    e("    mov     x8, #0")
    e(".Lph:")
    e("    ldr     x11, [x9, x8, lsl #3]")
    e("    ldr     x12, [x10, x8, lsl #3]")
    e("    fmov    d15, x12")
    e("    fmov    v15.d[1], x11")
    e("    str     q15, [x17, x8, lsl #4]")
    e("    add     x8, x8, #1")
    e("    cmp     x8, #16")
    e("    b.lo    .Lph")
    e("#if defined(__APPLE__)")
    e("    adrp    x11, .Lbswap_idx@PAGE")
    e("    add     x11, x11, .Lbswap_idx@PAGEOFF")
    e("#else")
    e("    adrp    x11, .Lbswap_idx")
    e("    add     x11, x11, :lo12:.Lbswap_idx")
    e("#endif")
    e("    ld1     {v25.16b}, [x11]")
    e("    cmp     x25, #128")
    e("    b.lo    .Ldone")
    e("    cmp     x25, #256")
    e("    b.lo    .Ltail")

    e(".Lloop:")
    e("    mov     x28, x21")
    e("    cbnz    w27, 1f")
    e("    mov     x28, x20")
    e("1:")
    emit_ctr_xor8(e, "a")
    emit_ctr_xor8(e, "b")
    emit_ghash_n(e, 16, "x28")
    e("    sub     x25, x25, #256")
    e("    cmp     x25, #256")
    e("    b.hs    .Lloop")

    e(".Ltail:")
    e("    cmp     x25, #128")
    e("    b.lo    .Ldone")
    e("    mov     x28, x21")
    e("    cbnz    w27, 2f")
    e("    mov     x28, x20")
    e("2:")
    emit_ctr_xor8(e, "t")
    emit_ghash_n(e, 8, "x28")

    e(".Ldone:")
    e("    fmov    x12, d24")
    e("    fmov    x11, v24.d[1]")
    e("    str     x11, [x23]")
    e("    str     x12, [x24]")
    e("    add     sp, sp, #256")
    e("    ldp     x27, x28, [sp], #16")
    e("    ldp     x25, x26, [sp], #16")
    e("    ldp     x23, x24, [sp], #16")
    e("    ldp     x21, x22, [sp], #16")
    e("    ldp     x19, x20, [sp], #16")
    e("    ldp     x29, x30, [sp], #16")
    e(".Lret:")
    e("    ret")
    e("#if !defined(__APPLE__)")
    e(".size cl_aes_gcm_arm64_crypt8, .-cl_aes_gcm_arm64_crypt8")
    e("#endif")
    e("#endif")
    e("#endif")
    e("")

    path = Path(__file__).resolve().parents[1] / "src" / "symmetric" / "aes_gcm_arm64.S"
    path.write_text("\n".join(out), encoding="utf-8")
    print(f"wrote {path} ({path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
