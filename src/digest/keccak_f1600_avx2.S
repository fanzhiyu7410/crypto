/*
 * Keccak-f[1600] AVX2 单流置换。
 *
 * 轮函数与寄存器/指令调度派生自 XKCP 的 KeccakP-1600-AVX2.s
 * （CRYPTOGAMS by <appro@openssl.org>、Ronny Van Keer；见 XKCP/CRYPTOGAMS
 * 许可条款）。本文件只保留 24 轮置换本身，并把入口改成 cryptolib 约定。
 *
 * 状态采用 XKCP AVX2 的 mapState 置换布局：
 *     p[i] = s[mapState[i]]
 * 其中 s[] 是标准 25 lane 状态。转换在 sha3.c 完成，本函数只处理 p[]。
 *
 * void cl_keccak_f1600_avx2(uint64_t p[25]);
 *   Win64 参数在 %rcx，SysV 在 %rdi。
 */
#if defined(__x86_64__) || defined(_M_X64)
#if defined(__GNUC__) || defined(__clang__)

.section .rodata
.balign 64
cl_keccak_rhotates_left:
    .quad   3,  18,  36,  41
    .quad   1,  62,  28,  27
    .quad  45,   6,  56,  39
    .quad  10,  61,  55,   8
    .quad   2,  15,  25,  20
    .quad  44,  43,  21,  14
cl_keccak_rhotates_right:
    .quad  64-3,  64-18,  64-36,  64-41
    .quad  64-1,  64-62,  64-28,  64-27
    .quad  64-45, 64-6,   64-56,  64-39
    .quad  64-10, 64-61,  64-55,  64-8
    .quad  64-2,  64-15,  64-25,  64-20
    .quad  64-44, 64-43,  64-21,  64-14
cl_keccak_iotas:
    .quad   0x0000000000000001, 0x0000000000000001, 0x0000000000000001, 0x0000000000000001
    .quad   0x0000000000008082, 0x0000000000008082, 0x0000000000008082, 0x0000000000008082
    .quad   0x800000000000808a, 0x800000000000808a, 0x800000000000808a, 0x800000000000808a
    .quad   0x8000000080008000, 0x8000000080008000, 0x8000000080008000, 0x8000000080008000
    .quad   0x000000000000808b, 0x000000000000808b, 0x000000000000808b, 0x000000000000808b
    .quad   0x0000000080000001, 0x0000000080000001, 0x0000000080000001, 0x0000000080000001
    .quad   0x8000000080008081, 0x8000000080008081, 0x8000000080008081, 0x8000000080008081
    .quad   0x8000000000008009, 0x8000000000008009, 0x8000000000008009, 0x8000000000008009
    .quad   0x000000000000008a, 0x000000000000008a, 0x000000000000008a, 0x000000000000008a
    .quad   0x0000000000000088, 0x0000000000000088, 0x0000000000000088, 0x0000000000000088
    .quad   0x0000000080008009, 0x0000000080008009, 0x0000000080008009, 0x0000000080008009
    .quad   0x000000008000000a, 0x000000008000000a, 0x000000008000000a, 0x000000008000000a
    .quad   0x000000008000808b, 0x000000008000808b, 0x000000008000808b, 0x000000008000808b
    .quad   0x800000000000008b, 0x800000000000008b, 0x800000000000008b, 0x800000000000008b
    .quad   0x8000000000008089, 0x8000000000008089, 0x8000000000008089, 0x8000000000008089
    .quad   0x8000000000008003, 0x8000000000008003, 0x8000000000008003, 0x8000000000008003
    .quad   0x8000000000008002, 0x8000000000008002, 0x8000000000008002, 0x8000000000008002
    .quad   0x8000000000000080, 0x8000000000000080, 0x8000000000000080, 0x8000000000000080
    .quad   0x000000000000800a, 0x000000000000800a, 0x000000000000800a, 0x000000000000800a
    .quad   0x800000008000000a, 0x800000008000000a, 0x800000008000000a, 0x800000008000000a
    .quad   0x8000000080008081, 0x8000000080008081, 0x8000000080008081, 0x8000000080008081
    .quad   0x8000000000008080, 0x8000000000008080, 0x8000000000008080, 0x8000000000008080
    .quad   0x0000000080000001, 0x0000000080000001, 0x0000000080000001, 0x0000000080000001
    .quad   0x8000000080008008, 0x8000000080008008, 0x8000000080008008, 0x8000000080008008

.text
.globl cl_keccak_f1600_avx2
#if defined(_WIN64) || defined(__CYGWIN__)
.def cl_keccak_f1600_avx2; .scl 2; .type 32; .endef
#else
.type cl_keccak_f1600_avx2, @function
#endif
.balign 32
cl_keccak_f1600_avx2:
#if defined(_WIN64) || defined(__CYGWIN__)
    /* Win64：xmm6–xmm15 非易失；完整保存低 128 位，高 128 位随 ABI 可变 */
    sub     $320,%rsp
    vmovdqu %ymm6,0(%rsp)
    vmovdqu %ymm7,32(%rsp)
    vmovdqu %ymm8,64(%rsp)
    vmovdqu %ymm9,96(%rsp)
    vmovdqu %ymm10,128(%rsp)
    vmovdqu %ymm11,160(%rsp)
    vmovdqu %ymm12,192(%rsp)
    vmovdqu %ymm13,224(%rsp)
    vmovdqu %ymm14,256(%rsp)
    vmovdqu %ymm15,288(%rsp)
#endif
    lea     cl_keccak_rhotates_left+96(%rip),%r8
    lea     cl_keccak_rhotates_right+96(%rip),%r9
    lea     cl_keccak_iotas(%rip),%r10
    mov     $24,%eax
#if defined(_WIN64) || defined(__CYGWIN__)
    mov     %rcx,%r11
#else
    mov     %rdi,%r11
#endif
    lea     96(%r11),%r11
    vpbroadcastq    -96(%r11),%ymm0         /* P[0] */
    vmovdqu         8+32*0-96(%r11),%ymm1    /* P[1..4] */
    vmovdqu         8+32*1-96(%r11),%ymm2
    vmovdqu         8+32*2-96(%r11),%ymm3
    vmovdqu         8+32*3-96(%r11),%ymm4
    vmovdqu         8+32*4-96(%r11),%ymm5
    vmovdqu         8+32*5-96(%r11),%ymm6

.Lcl_keccak_avx2_round:
    /* Theta */
    vpshufd     $0b01001110,%ymm2,%ymm13
    vpxor       %ymm3,%ymm5,%ymm12
    vpxor       %ymm6,%ymm4,%ymm9
    vpxor       %ymm1,%ymm12,%ymm12
    vpxor       %ymm9,%ymm12,%ymm12         /* C[1..4] */

    vpermq      $0b10010011,%ymm12,%ymm11
    vpxor       %ymm2,%ymm13,%ymm13
    vpermq      $0b01001110,%ymm13,%ymm7

    vpsrlq      $63,%ymm12,%ymm8
    vpaddq      %ymm12,%ymm12,%ymm9
    vpor        %ymm9,%ymm8,%ymm8           /* ROL64(C[1..4],1) */

    vpermq      $0b00111001,%ymm8,%ymm15
    vpxor       %ymm11,%ymm8,%ymm14
    vpermq      $0b00000000,%ymm14,%ymm14   /* D[0..0] = ROL64(C[1],1) ^ C[4] */

    vpxor       %ymm0,%ymm13,%ymm13
    vpxor       %ymm7,%ymm13,%ymm13         /* C[0..0] */

    vpsrlq      $63,%ymm13,%ymm7
    vpaddq      %ymm13,%ymm13,%ymm8
    vpor        %ymm7,%ymm8,%ymm8           /* ROL64(C[0..0],1) */

    vpxor       %ymm14,%ymm2,%ymm2          /* ^= D[0..0] */
    vpxor       %ymm14,%ymm0,%ymm0          /* ^= D[0..0] */

    vpblendd    $0b11000000,%ymm8,%ymm15,%ymm15
    vpblendd    $0b00000011,%ymm13,%ymm11,%ymm11
    vpxor       %ymm11,%ymm15,%ymm15        /* D[1..4] = ROL64(C[2..4,0),1) ^ C[0..3] */

    /* Rho + Pi + pre-Chi shuffle */
    vpsllvq     0*32-96(%r8),%ymm2,%ymm10
    vpsrlvq     0*32-96(%r9),%ymm2,%ymm2
    vpor        %ymm10,%ymm2,%ymm2

    vpxor       %ymm15,%ymm3,%ymm3          /* ^= D[1..4] from Theta */
    vpsllvq     2*32-96(%r8),%ymm3,%ymm11
    vpsrlvq     2*32-96(%r9),%ymm3,%ymm3
    vpor        %ymm11,%ymm3,%ymm3

    vpxor       %ymm15,%ymm4,%ymm4          /* ^= D[1..4] from Theta */
    vpsllvq     3*32-96(%r8),%ymm4,%ymm12
    vpsrlvq     3*32-96(%r9),%ymm4,%ymm4
    vpor        %ymm12,%ymm4,%ymm4

    vpxor       %ymm15,%ymm5,%ymm5          /* ^= D[1..4] from Theta */
    vpsllvq     4*32-96(%r8),%ymm5,%ymm13
    vpsrlvq     4*32-96(%r9),%ymm5,%ymm5
    vpor        %ymm13,%ymm5,%ymm5

    vpxor       %ymm15,%ymm6,%ymm6          /* ^= D[1..4] from Theta */
    vpermq      $0b10001101,%ymm2,%ymm10    /* ymm2 -> future ymm3 */
    vpermq      $0b10001101,%ymm3,%ymm11    /* ymm3 -> future ymm4 */
    vpsllvq     5*32-96(%r8),%ymm6,%ymm14
    vpsrlvq     5*32-96(%r9),%ymm6,%ymm8
    vpor        %ymm14,%ymm8,%ymm8          /* ymm6 -> future ymm1 */

    vpxor       %ymm15,%ymm1,%ymm1          /* ^= D[1..4] from Theta */
    vpermq      $0b00011011,%ymm4,%ymm12    /* ymm4 -> future ymm5 */
    vpermq      $0b01110010,%ymm5,%ymm13    /* ymm5 -> future ymm6 */
    vpsllvq     1*32-96(%r8),%ymm1,%ymm15
    vpsrlvq     1*32-96(%r9),%ymm1,%ymm9
    vpor        %ymm15,%ymm9,%ymm9          /* ymm1 -> future ymm2 */

    /* Chi */
    vpsrldq     $8,%ymm8,%ymm14
    vpandn      %ymm14,%ymm8,%ymm7          /* tgting  [0][0] [0][0] [0][0] [0][0] */

    vpblendd    $0b00001100,%ymm13,%ymm9,%ymm3      /*               [4][4] [2][0] */
    vpblendd    $0b00001100,%ymm9,%ymm11,%ymm15     /*               [4][0] [2][1] */
    vpblendd    $0b00001100,%ymm11,%ymm10,%ymm5     /*               [4][2] [2][4] */
    vpblendd    $0b00001100,%ymm10,%ymm9,%ymm14     /*               [4][3] [2][0] */
    vpblendd    $0b00110000,%ymm11,%ymm3,%ymm3      /*        [1][3] [4][4] [2][0] */
    vpblendd    $0b00110000,%ymm12,%ymm15,%ymm15    /*        [1][4] [4][0] [2][1] */
    vpblendd    $0b00110000,%ymm9,%ymm5,%ymm5       /*        [1][0] [4][2] [2][4] */
    vpblendd    $0b00110000,%ymm13,%ymm14,%ymm14    /*        [1][1] [4][3] [2][0] */
    vpblendd    $0b11000000,%ymm12,%ymm3,%ymm3      /* [3][2] [1][3] [4][4] [2][0] */
    vpblendd    $0b11000000,%ymm13,%ymm15,%ymm15    /* [3][3] [1][4] [4][0] [2][1] */
    vpblendd    $0b11000000,%ymm13,%ymm5,%ymm5      /* [3][3] [1][0] [4][2] [2][4] */
    vpblendd    $0b11000000,%ymm11,%ymm14,%ymm14    /* [3][4] [1][1] [4][3] [2][0] */
    vpandn      %ymm15,%ymm3,%ymm3                  /* tgting  [3][1] [1][2] [4][3] [2][4] */
    vpandn      %ymm14,%ymm5,%ymm5                  /* tgting  [3][2] [1][4] [4][1] [2][3] */

    vpblendd    $0b00001100,%ymm9,%ymm12,%ymm6      /*               [4][0] [2][3] */
    vpblendd    $0b00001100,%ymm12,%ymm10,%ymm15    /*               [4][1] [2][4] */
    vpxor       %ymm10,%ymm3,%ymm3
    vpblendd    $0b00110000,%ymm10,%ymm6,%ymm6      /*        [1][2] [4][0] [2][3] */
    vpblendd    $0b00110000,%ymm11,%ymm15,%ymm15    /*        [1][3] [4][1] [2][4] */
    vpxor       %ymm12,%ymm5,%ymm5
    vpblendd    $0b11000000,%ymm11,%ymm6,%ymm6      /* [3][4] [1][2] [4][0] [2][3] */
    vpblendd    $0b11000000,%ymm9,%ymm15,%ymm15     /* [3][0] [1][3] [4][1] [2][4] */
    vpandn      %ymm15,%ymm6,%ymm6                  /* tgting  [3][3] [1][1] [4][4] [2][2] */
    vpxor       %ymm13,%ymm6,%ymm6

    vpermq      $0b00011110,%ymm8,%ymm4             /* [0][1] [0][2] [0][4] [0][3] */
    vpblendd    $0b00110000,%ymm0,%ymm4,%ymm15      /* [0][1] [0][0] [0][4] [0][3] */
    vpermq      $0b00111001,%ymm8,%ymm1             /* [0][1] [0][4] [0][3] [0][2] */
    vpblendd    $0b11000000,%ymm0,%ymm1,%ymm1       /* [0][0] [0][4] [0][3] [0][2] */
    vpandn      %ymm15,%ymm1,%ymm1                  /* tgting  [0][4] [0][3] [0][2] [0][1] */

    vpblendd    $0b00001100,%ymm12,%ymm11,%ymm2     /*               [4][1] [2][1] */
    vpblendd    $0b00001100,%ymm11,%ymm13,%ymm14    /*               [4][2] [2][2] */
    vpblendd    $0b00110000,%ymm13,%ymm2,%ymm2      /*        [1][1] [4][1] [2][1] */
    vpblendd    $0b00110000,%ymm10,%ymm14,%ymm14    /*        [1][2] [4][2] [2][2] */
    vpblendd    $0b11000000,%ymm10,%ymm2,%ymm2      /* [3][1] [1][1] [4][1] [2][1] */
    vpblendd    $0b11000000,%ymm12,%ymm14,%ymm14    /* [3][2] [1][2] [4][2] [2][2] */
    vpandn      %ymm14,%ymm2,%ymm2                  /* tgting  [3][0] [1][0] [4][0] [2][0] */
    vpxor       %ymm9,%ymm2,%ymm2

    vpermq      $0b00000000,%ymm7,%ymm7             /* [0][0] [0][0] [0][0] [0][0] */
    vpermq      $0b00011011,%ymm3,%ymm3             /* post-Chi shuffle */
    vpermq      $0b10001101,%ymm5,%ymm5
    vpermq      $0b01110010,%ymm6,%ymm6

    vpblendd    $0b00001100,%ymm10,%ymm13,%ymm4     /*               [4][3] [2][2] */
    vpblendd    $0b00001100,%ymm13,%ymm12,%ymm14    /*               [4][4] [2][3] */
    vpblendd    $0b00110000,%ymm12,%ymm4,%ymm4      /*        [1][4] [4][3] [2][2] */
    vpblendd    $0b00110000,%ymm9,%ymm14,%ymm14     /*        [1][0] [4][4] [2][3] */
    vpblendd    $0b11000000,%ymm9,%ymm4,%ymm4       /* [3][0] [1][4] [4][3] [2][2] */
    vpblendd    $0b11000000,%ymm10,%ymm14,%ymm14    /* [3][1] [1][0] [4][4] [2][3] */
    vpandn      %ymm14,%ymm4,%ymm4                  /* tgting  [3][4] [1][3] [4][2] [2][1] */

    vpxor       %ymm7,%ymm0,%ymm0
    vpxor       %ymm8,%ymm1,%ymm1
    vpxor       %ymm11,%ymm4,%ymm4

    /* Iota */
    vpxor       (%r10),%ymm0,%ymm0
    lea         32(%r10),%r10

    dec         %eax
    jnz         .Lcl_keccak_avx2_round

    vmovq       %xmm0,-96(%r11)
    vmovdqu     %ymm1,8+32*0-96(%r11)
    vmovdqu     %ymm2,8+32*1-96(%r11)
    vmovdqu     %ymm3,8+32*2-96(%r11)
    vmovdqu     %ymm4,8+32*3-96(%r11)
    vmovdqu     %ymm5,8+32*4-96(%r11)
    vmovdqu     %ymm6,8+32*5-96(%r11)
#if defined(_WIN64) || defined(__CYGWIN__)
    /* 先清上部状态，再恢复非易失向量寄存器，避免破坏其高 128 位 */
    vzeroupper
    vmovdqu 0(%rsp),%ymm6
    vmovdqu 32(%rsp),%ymm7
    vmovdqu 64(%rsp),%ymm8
    vmovdqu 96(%rsp),%ymm9
    vmovdqu 128(%rsp),%ymm10
    vmovdqu 160(%rsp),%ymm11
    vmovdqu 192(%rsp),%ymm12
    vmovdqu 224(%rsp),%ymm13
    vmovdqu 256(%rsp),%ymm14
    vmovdqu 288(%rsp),%ymm15
    add     $320,%rsp
    ret
#else
    vzeroupper
    ret
#endif
#if !defined(_WIN64) && !defined(__CYGWIN__)
.size cl_keccak_f1600_avx2, .-cl_keccak_f1600_avx2
#endif

#endif /* __GNUC__ || __clang__ */
#endif /* x86_64 */

#if defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
