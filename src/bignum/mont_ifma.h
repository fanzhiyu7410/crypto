#ifndef CRYPTOLIB_MONT_IFMA_H
#define CRYPTOLIB_MONT_IFMA_H

#include <stdint.h>

/*
 * AVX512-IFMA 1024 位模乘（radix 2^52，20 肢，R' = 2^1040）。
 *
 * 与 ADX 内核的 R = 2^1024 不同：radix 2^52 下 Montgomery 基为 2^1040，
 * 因此只能整体用于 1024 位模幂（入口换基、出口换回），不能逐次
 * 当作 cl_mont_mul_u64(nw=16) 的插入替换。
 */

#define CL_IFMA_LIMBS 20

/* AVX512F + AVX512IFMA 且 OS 已开启 ZMM 状态 */
int cl_mont_mul1024_ifma_available(void);

/* n0 = -m^{-1} mod 2^64 → -m^{-1} mod 2^52 */
uint64_t cl_ifma_n0_52(uint64_t n0);

/* 16×u64（1024 位）↔ 20×52 位肢；输入输出均为小端 */
void cl_ifma_to52(uint64_t r[CL_IFMA_LIMBS], const uint64_t a[16]);
void cl_ifma_from52(uint64_t r[16], const uint64_t a[CL_IFMA_LIMBS]);

/*
 * r = a·b·R'^{-1} mod m，R' = 2^1040，结果完全约减（< m）。
 * a/b 的 20 肢须各自 < 2^52；取值 < 2^1040 即可（不必 < m）。
 * almost 仅为接口对齐保留：本内核总是完全约减，两者都正确。
 */
void cl_ifma_mul52(uint64_t r[CL_IFMA_LIMBS],
                   const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t b[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52,
                   int almost);

void cl_ifma_sqr52(uint64_t r[CL_IFMA_LIMBS],
                   const uint64_t a[CL_IFMA_LIMBS],
                   const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52,
                   int almost);

/*
 * 双流：两条互不相关的 Montgomery 乘共用同一个轮循环。
 * 单流的瓶颈是每轮 u 的串行链（取低肢→imul→广播→madd52），
 * 两流并行可把这条链摊掉，端口才成为瓶颈（CRT 的 p/q 正好独立）。
 */
void cl_ifma_mul52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t b1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t b2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02);

void cl_ifma_sqr52x2(uint64_t r1[CL_IFMA_LIMBS],
                     const uint64_t a1[CL_IFMA_LIMBS],
                     const uint64_t m1[CL_IFMA_LIMBS], uint64_t n01,
                     uint64_t r2[CL_IFMA_LIMBS],
                     const uint64_t a2[CL_IFMA_LIMBS],
                     const uint64_t m2[CL_IFMA_LIMBS], uint64_t n02);

/* 同一算法的标量参考实现（__int128 CIOS），供差分测试与无 IFMA 机器使用 */
void cl_ifma_mul52_c(uint64_t r[CL_IFMA_LIMBS],
                     const uint64_t a[CL_IFMA_LIMBS],
                     const uint64_t b[CL_IFMA_LIMBS],
                     const uint64_t m[CL_IFMA_LIMBS], uint64_t n0_52);

#endif /* CRYPTOLIB_MONT_IFMA_H */
