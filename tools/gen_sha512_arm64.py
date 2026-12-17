#!/usr/bin/env python3
"""Generate src/digest/sha512_arm64.S"""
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

regs = ["x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"]


def emit_rnd(out, i, schedule):
    """
    每轮：T1 = h + S1(e) + Ch(e,f,g) + K[i] + W[i]，
    e' = d + T1，a' = T1 + S0(a) + Maj(a,b,c)。

    T1 直接累加到 h 的寄存器（h 的旧值此后不再使用），轮末无需 mov，
    寄存器轮转即完成重命名。Maj 用 (a^b)&c ^ (a&b)：4 条，原先 6 条。
    消息调度与轮函数都只用 x3~x8，S0/S1 提前发射以填补延迟。
    """
    a, b, c, d, e, f, g, h = regs
    wi = i & 15
    if schedule:
        out.append(f"    /* schedule W[{i}] */")
        if wi != 15:
            # W[i-16]、W[i-15] 在环形缓冲中相邻，一次 ldp 取回
            out.append(f"    ldp     x5, x6, [sp, #{((i - 16) & 15) * 8}]")
        else:
            out.append(f"    ldr     x5, [sp, #{((i - 16) & 15) * 8}]")
            out.append(f"    ldr     x6, [sp, #{((i - 15) & 15) * 8}]")
        out.append(f"    ldr     x4, [sp, #{((i - 2) & 15) * 8}]")
        out.append(f"    ldr     x3, [sp, #{((i - 7) & 15) * 8}]")
        out.append("    ror     x8, x4, #19")
        out.append("    ror     x7, x6, #1")
        out.append("    eor     x8, x8, x4, ror #61")
        out.append("    eor     x7, x7, x6, ror #8")
        out.append("    eor     x8, x8, x4, lsr #6")
        out.append("    eor     x7, x7, x6, lsr #7")
        out.append("    add     x5, x5, x3")
        out.append("    add     x5, x5, x7")
        out.append("    add     x7, x5, x8")
        out.append(f"    str     x7, [sp, #{wi * 8}]")
    else:
        out.append(f"    ldr     x7, [sp, #{wi * 8}]")

    out.append(f"    /* round {i} */")
    out.append(f"    ror     x3, {e}, #14")
    out.append(f"    ror     x5, {a}, #28")
    out.append(f"    eor     x3, x3, {e}, ror #18")
    out.append(f"    bic     x8, {g}, {e}")
    out.append(f"    eor     x5, x5, {a}, ror #34")
    out.append(f"    and     x6, {e}, {f}")
    out.append(f"    eor     x3, x3, {e}, ror #41")
    out.append("    eor     x8, x8, x6")
    out.append(f"    eor     x5, x5, {a}, ror #39")
    out.append(f"    ldr     x6, [x23, #{i * 8}]")  # K base in x23
    out.append(f"    add     {h}, {h}, x3")
    out.append(f"    add     {h}, {h}, x8")
    out.append(f"    add     {h}, {h}, x6")
    out.append(f"    add     {h}, {h}, x7")
    out.append(f"    add     {d}, {d}, {h}")
    out.append(f"    eor     x8, {a}, {b}")
    out.append(f"    and     x8, x8, {c}")
    out.append(f"    and     x6, {a}, {b}")
    out.append("    eor     x8, x8, x6")
    out.append(f"    add     {h}, {h}, x5")
    out.append(f"    add     {h}, {h}, x8")
    regs[:] = [h, a, b, c, d, e, f, g]


def main():
    out = [
        "/*",
        " * cryptolib SHA-512 AArch64 soft asm (self-authored).",
        " * 环形 w[16]；无 SHA512 ISA 的 SoC 走此路径。",
        " * void cl_sha512_blocks_arm(uint64_t state[8], const uint8_t *data, size_t nblocks);",
        " */",
        "#if defined(__aarch64__)",
        "#if defined(__GNUC__) || defined(__clang__)",
        "",
        ".text",
        ".arch armv8-a",
        "",
        "/* Darwin C 符号带前导下划线 */",
        "#if defined(__APPLE__)",
        "#define CL_ASM_SYM(name) _##name",
        "#else",
        "#define CL_ASM_SYM(name) name",
        "#endif",
        "",
        "#if defined(__APPLE__)",
        ".section __TEXT,__const",
        "#else",
        ".section .rodata",
        "#endif",
        ".align 3",
        ".Lsha512_k:",
    ]
    for i in range(0, 80, 4):
        out.append(
            "    .quad 0x%016X, 0x%016X, 0x%016X, 0x%016X"
            % (K[i], K[i + 1], K[i + 2], K[i + 3])
        )

    out += [
        "",
        ".text",
        ".align 4",
        ".globl CL_ASM_SYM(cl_sha512_blocks_arm)",
        "#if !defined(__APPLE__)",
        ".type cl_sha512_blocks_arm, %function",
        "#endif",
        "CL_ASM_SYM(cl_sha512_blocks_arm):",
        "    cbz     x2, .Lsha512_ret",
        "    stp     x29, x30, [sp, #-16]!",
        "    mov     x29, sp",
        "    stp     x19, x20, [sp, #-16]!",
        "    stp     x21, x22, [sp, #-16]!",
        "    stp     x23, x24, [sp, #-16]!",
        "    stp     x25, x26, [sp, #-16]!",
        "    stp     x27, x28, [sp, #-16]!",
        "    sub     sp, sp, #192",
        "    mov     x19, x0",
        "    mov     x20, x1",
        "    mov     x21, x2",
        "#if defined(__APPLE__)",
        "    adrp    x23, .Lsha512_k@PAGE",
        "    add     x23, x23, .Lsha512_k@PAGEOFF",
        "#else",
        "    adrp    x23, .Lsha512_k",
        "    add     x23, x23, :lo12:.Lsha512_k",
        "#endif",
        "",
        ".Lsha512_block:",
    ]
    for i in range(0, 16, 2):
        out.append(f"    ldp     x3, x4, [x20, #{i * 8}]")
        out.append("    rev     x3, x3")
        out.append("    rev     x4, x4")
        out.append(f"    stp     x3, x4, [sp, #{i * 8}]")

    out += [
        "    ldp     x10, x11, [x19]",
        "    ldp     x12, x13, [x19, #16]",
        "    ldp     x14, x15, [x19, #32]",
        "    ldp     x16, x17, [x19, #48]",
        "    stp     x10, x11, [sp, #128]",
        "    stp     x12, x13, [sp, #144]",
        "    stp     x14, x15, [sp, #160]",
        "    stp     x16, x17, [sp, #176]",
        "",
    ]

    regs[:] = ["x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"]
    for i in range(16):
        emit_rnd(out, i, False)
    for i in range(16, 80):
        emit_rnd(out, i, True)

    a, b, c, d, e, f, g, h = regs
    out += [
        "    ldp     x3, x4, [sp, #128]",
        "    ldp     x5, x6, [sp, #144]",
        "    ldp     x7, x8, [sp, #160]",
        "    ldp     x9, x22, [sp, #176]",
        f"    add     {a}, {a}, x3",
        f"    add     {b}, {b}, x4",
        f"    add     {c}, {c}, x5",
        f"    add     {d}, {d}, x6",
        f"    add     {e}, {e}, x7",
        f"    add     {f}, {f}, x8",
        f"    add     {g}, {g}, x9",
        f"    add     {h}, {h}, x22",
        f"    stp     {a}, {b}, [x19]",
        f"    stp     {c}, {d}, [x19, #16]",
        f"    stp     {e}, {f}, [x19, #32]",
        f"    stp     {g}, {h}, [x19, #48]",
        "    add     x20, x20, #128",
        "    subs    x21, x21, #1",
        "    b.ne    .Lsha512_block",
        "",
        "    add     sp, sp, #192",
        "    ldp     x27, x28, [sp], #16",
        "    ldp     x25, x26, [sp], #16",
        "    ldp     x23, x24, [sp], #16",
        "    ldp     x21, x22, [sp], #16",
        "    ldp     x19, x20, [sp], #16",
        "    ldp     x29, x30, [sp], #16",
        ".Lsha512_ret:",
        "    ret",
        "#if !defined(__APPLE__)",
        ".size cl_sha512_blocks_arm, .-cl_sha512_blocks_arm",
        "#endif",
        "",
        "#endif",
        "#endif",
        "",
    ]

    root = Path(__file__).resolve().parents[1]
    path = root / "src" / "digest" / "sha512_arm64.S"
    path.write_text("\n".join(out), encoding="utf-8", newline="\n")
    print(f"wrote {path} ({len(out)} lines), final regs={regs}")


if __name__ == "__main__":
    main()
