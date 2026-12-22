/*
 * ARMv8 AES-CTR32 / AES-GCM 8 路交织内核（模板，被两个编译单元包含）。
 *
 *   aes_gcm_arm.c       -march=armv8-a+crypto        基线，任何带 AES/PMULL 的核
 *   aes_gcm_arm_eor3.c  -march=armv8.2-a+crypto+sha3 三路异或用 EOR3（M 系列等）
 *
 * 必须分成两个编译单元：带 +sha3 时编译器会把普通连续异或也合成 EOR3，
 * 在没有该扩展的核上触发 SIGILL，函数内的运行时判断拦不住。
 *
 * 调度依据：A75 上 AESE+AESMC 与 PMULL 共用一条管线，逐轮插入两块的
 * GHASH，让 PMULL 填 AES 的空隙；M 系列四条管线都能执行，8 路加乱序
 * 窗口足以掩盖延迟。
 */
#include <arm_neon.h>

#define KN_INLINE static inline __attribute__((always_inline))

/* AESE 与 AESMC 必须相邻才能融合，写进同一条 asm 防止被拆开 */
#define KN_AES(b, k)                                                           \
    __asm__("aese %0.16b, %1.16b\n\taesmc %0.16b, %0.16b" : "+w"(b) : "w"(k))

KN_INLINE uint8x16_t kn_pmull(uint8x16_t a, uint8x16_t b)
{
    uint8x16_t r;
    __asm__("pmull %0.1q, %1.1d, %2.1d" : "=w"(r) : "w"(a), "w"(b));
    return r;
}

KN_INLINE uint8x16_t kn_pmull2(uint8x16_t a, uint8x16_t b)
{
    uint8x16_t r;
    __asm__("pmull2 %0.1q, %1.2d, %2.2d" : "=w"(r) : "w"(a), "w"(b));
    return r;
}

KN_INLINE uint8x16_t kn_xor3(uint8x16_t a, uint8x16_t b, uint8x16_t c)
{
#if defined(KN_EOR3)
    __asm__("eor3 %0.16b, %0.16b, %1.16b, %2.16b" : "+w"(a) : "w"(b), "w"(c));
    return a;
#else
    return veorq_u8(a, veorq_u8(b, c));
#endif
}

KN_INLINE uint8x16_t kn_zip1(uint8x16_t a, uint8x16_t b)
{
    return vreinterpretq_u8_u64(
        vzip1q_u64(vreinterpretq_u64_u8(a), vreinterpretq_u64_u8(b)));
}

KN_INLINE uint8x16_t kn_zip2(uint8x16_t a, uint8x16_t b)
{
    return vreinterpretq_u8_u64(
        vzip2q_u64(vreinterpretq_u64_u8(a), vreinterpretq_u64_u8(b)));
}

/* d0 ^ d1，结果在 d0；只用 64 位操作 */
KN_INLINE uint8x16_t kn_mid(uint8x16_t a)
{
    uint8x16_t r;
    __asm__("mov %d0, %1.d[1]\n\teor %0.8b, %0.8b, %1.8b" : "=&w"(r) : "w"(a));
    return r;
}

/*
 * GHASH 域：数据只做 rev64，于是 d0=高 64 位、d1=低 64 位；H 表按同样
 * 顺序存放，省掉每块一次 ext。两块的 Karatsuba 中项打包进一个向量。
 */
typedef struct {
    uint8x16_t h[8];  /* H^8..H^1（已 twist） */
    uint8x16_t hm[4]; /* 每两块一组的 hi^lo，d0 属前一块 */
    uint8x16_t hs[4]; /* hm 交换两半 */
} KnHash;

KN_INLINE void kn_hash_init(KnHash *t, const uint64_t *ph, const uint64_t *pl)
{
    int i;

    for (i = 0; i < 8; i++)
        t->h[i] = vreinterpretq_u8_u64(
            vcombine_u64(vcreate_u64(ph[7 - i]), vcreate_u64(pl[7 - i])));
    for (i = 0; i < 4; i++)
        t->hm[i] = veorq_u8(kn_zip1(t->h[2 * i], t->h[2 * i + 1]),
                            kn_zip2(t->h[2 * i], t->h[2 * i + 1]));
    for (i = 0; i < 4; i++)
        t->hs[i] = vextq_u8(t->hm[i], t->hm[i], 8);
}

/*
 * Karatsuba 中项。KN_EOR3 对应的宽核（M 系列、Neoverse）两块打包成一个向量
 * 指令更少；A75 一类核每拍只能完成一条 128 位操作，拆成 64 位操作更省。
 */
#if defined(KN_EOR3)
#define KN_MID_SPLIT() xm = veorq_u8(kn_zip1(x0, x1), kn_zip2(x0, x1))
#define KN_M0 xm
#define KN_M1PMULL(hp, hs) kn_pmull2(xm, hp)
#else
#define KN_MID_SPLIT()                                                         \
    do {                                                                       \
        xm = kn_mid(x0);                                                       \
        xn = kn_mid(x1);                                                       \
    } while (0)
#define KN_M0 xm
#define KN_M1PMULL(hp, hs) kn_pmull(xn, hs)
#endif

/* 一组两块拆成 4 段，分别插在 AES 半轮之间；第 0 组直接赋值，省去清零与异或 */
#define KN_H_A(p)                                                              \
    do {                                                                       \
        x0 = vrev64q_u8(vld1q_u8(hsrc + (p) * 32));                            \
        x1 = vrev64q_u8(vld1q_u8(hsrc + (p) * 32 + 16));                       \
        if ((p) == 0)                                                          \
            x0 = veorq_u8(x0, y);                                              \
        KN_MID_SPLIT();                                                        \
    } while (0)

#define KN_H_MUL(p, acc, a, b)                                                 \
    do {                                                                       \
        if ((p) == 0)                                                          \
            acc = veorq_u8(a, b);                                              \
        else                                                                   \
            acc = kn_xor3(acc, a, b);                                          \
    } while (0)

#define KN_H_B(p)                                                              \
    KN_H_MUL(p, hh, kn_pmull(x0, t.h[2 * (p)]), kn_pmull(x1, t.h[2 * (p) + 1]))
#define KN_H_C(p)                                                              \
    KN_H_MUL(p, ll, kn_pmull2(x0, t.h[2 * (p)]),                               \
             kn_pmull2(x1, t.h[2 * (p) + 1]))
#define KN_H_D(p)                                                              \
    KN_H_MUL(p, mm, kn_pmull(KN_M0, t.hm[p]), KN_M1PMULL(t.hm[p], t.hs[p]))

#define KN_HASH2(p)                                                            \
    do {                                                                       \
        KN_H_A(p);                                                             \
        KN_H_B(p);                                                             \
        KN_H_C(p);                                                             \
        KN_H_D(p);                                                             \
    } while (0)

/* 返回值与数据同序（d0=高 64 位） */
KN_INLINE uint8x16_t kn_reduce(uint8x16_t ll, uint8x16_t mm, uint8x16_t hh)
{
    const uint8x16_t c2 =
        vreinterpretq_u8_u64(vdupq_n_u64(0xc200000000000000ULL));
    uint8x16_t t;

    mm = kn_xor3(mm, ll, hh);
    t = kn_pmull(ll, c2);
    mm = kn_xor3(mm, vextq_u8(ll, ll, 8), t);
    t = kn_pmull(mm, c2);
    hh = kn_xor3(hh, vextq_u8(mm, mm, 8), t);
    return vextq_u8(hh, hh, 8);
}

#define KN_ROUND_MIX(r, mid, end)                                              \
    do {                                                                       \
        uint8x16_t k_ = vld1q_u8(rk + (r) * 16);                               \
        KN_AES(b0, k_);                                                        \
        KN_AES(b1, k_);                                                        \
        KN_AES(b2, k_);                                                        \
        KN_AES(b3, k_);                                                        \
        mid;                                                                   \
        KN_AES(b4, k_);                                                        \
        KN_AES(b5, k_);                                                        \
        KN_AES(b6, k_);                                                        \
        KN_AES(b7, k_);                                                        \
        end;                                                                   \
    } while (0)

#define KN_ROUND(r) KN_ROUND_MIX(r, (void)0, (void)0)

/* 计数器在通用寄存器里递增，只占一条向量插入 */
#define KN_CTR(b, i)                                                           \
    b = vreinterpretq_u8_u32(                                                  \
        vsetq_lane_u32(__builtin_bswap32(ctr + (i)), base, 3))

#define KN_LAST(b, i)                                                          \
    b = kn_xor3(vaeseq_u8(b, ka), kz, vld1q_u8(in + (i) * 16))

#define KN_DECL                                                                \
    const uint8x16_t ka = vld1q_u8(rk + (nr - 1) * 16);                        \
    const uint8x16_t kz = vld1q_u8(rk + nr * 16);                              \
    const uint32x4_t base = vreinterpretq_u32_u8(vld1q_u8(counter));           \
    uint32_t ctr = __builtin_bswap32(vgetq_lane_u32(base, 3))

#define KN_CTR8()                                                              \
    do {                                                                       \
        KN_CTR(b0, 0);                                                         \
        KN_CTR(b1, 1);                                                         \
        KN_CTR(b2, 2);                                                         \
        KN_CTR(b3, 3);                                                         \
        KN_CTR(b4, 4);                                                         \
        KN_CTR(b5, 5);                                                         \
        KN_CTR(b6, 6);                                                         \
        KN_CTR(b7, 7);                                                         \
        ctr += 8u;                                                             \
    } while (0)

#define KN_TAIL_ROUNDS()                                                       \
    do {                                                                       \
        if (nr > 10) {                                                         \
            KN_ROUND(9);                                                       \
            KN_ROUND(10);                                                      \
        }                                                                      \
        if (nr > 12) {                                                         \
            KN_ROUND(11);                                                      \
            KN_ROUND(12);                                                      \
        }                                                                      \
    } while (0)

#define KN_STORE8()                                                            \
    do {                                                                       \
        KN_LAST(b0, 0);                                                        \
        KN_LAST(b1, 1);                                                        \
        KN_LAST(b2, 2);                                                        \
        KN_LAST(b3, 3);                                                        \
        KN_LAST(b4, 4);                                                        \
        KN_LAST(b5, 5);                                                        \
        KN_LAST(b6, 6);                                                        \
        KN_LAST(b7, 7);                                                        \
        vst1q_u8(out, b0);                                                     \
        vst1q_u8(out + 16, b1);                                                \
        vst1q_u8(out + 32, b2);                                                \
        vst1q_u8(out + 48, b3);                                                \
        vst1q_u8(out + 64, b4);                                                \
        vst1q_u8(out + 80, b5);                                                \
        vst1q_u8(out + 96, b6);                                                \
        vst1q_u8(out + 112, b7);                                               \
    } while (0)

/* counter 为首块所用值，返回时指向下一块；只有低 32 位递增 */
KN_INLINE void kn_ctr32(const uint8_t *rk, int nr, uint8_t counter[16],
                        const uint8_t *in, uint8_t *out, size_t nwin)
{
    KN_DECL;

    while (nwin-- > 0) {
        uint8x16_t b0, b1, b2, b3, b4, b5, b6, b7;

        KN_CTR8();
        KN_ROUND(0);
        KN_ROUND(1);
        KN_ROUND(2);
        KN_ROUND(3);
        KN_ROUND(4);
        KN_ROUND(5);
        KN_ROUND(6);
        KN_ROUND(7);
        KN_ROUND(8);
        KN_TAIL_ROUNDS();
        KN_STORE8();
        in += 128;
        out += 128;
    }
    vst1q_u8(counter, vreinterpretq_u8_u32(vsetq_lane_u32(
                          __builtin_bswap32(ctr), base, 3)));
}

/*
 * 加密哈希上一窗密文，解密哈希本窗密文；本窗的读取全部先于写出，
 * 所以 in == out 安全。
 */
KN_INLINE void kn_gcm(const uint8_t *rk, int nr, uint8_t counter[16],
                      const uint8_t *in, uint8_t *out, size_t nwin,
                      uint64_t *y_hi, uint64_t *y_lo, const uint64_t *ph,
                      const uint64_t *pl, int encrypt)
{
    const uint8_t *hsrc = encrypt ? NULL : in;
    uint8x16_t y = vreinterpretq_u8_u64(
        vcombine_u64(vcreate_u64(*y_hi), vcreate_u64(*y_lo)));
    uint8x16_t ll, mm, hh, x0, x1, xm;
#if !defined(KN_EOR3)
    uint8x16_t xn;
#endif
    KnHash t;
    KN_DECL;

    kn_hash_init(&t, ph, pl);
    while (nwin-- > 0) {
        uint8x16_t b0, b1, b2, b3, b4, b5, b6, b7;

        KN_CTR8();
        if (hsrc != NULL) {
            KN_ROUND_MIX(0, KN_H_A(0), KN_H_B(0));
            KN_ROUND_MIX(1, KN_H_C(0), KN_H_D(0));
            KN_ROUND_MIX(2, KN_H_A(1), KN_H_B(1));
            KN_ROUND_MIX(3, KN_H_C(1), KN_H_D(1));
            KN_ROUND_MIX(4, KN_H_A(2), KN_H_B(2));
            KN_ROUND_MIX(5, KN_H_C(2), KN_H_D(2));
            KN_ROUND_MIX(6, KN_H_A(3), KN_H_B(3));
            KN_ROUND_MIX(7, KN_H_C(3), KN_H_D(3));
            KN_ROUND_MIX(8, y = kn_reduce(ll, mm, hh), (void)0);
        } else {
            KN_ROUND(0);
            KN_ROUND(1);
            KN_ROUND(2);
            KN_ROUND(3);
            KN_ROUND(4);
            KN_ROUND(5);
            KN_ROUND(6);
            KN_ROUND(7);
            KN_ROUND(8);
        }
        KN_TAIL_ROUNDS();
        KN_STORE8();
        in += 128;
        hsrc = encrypt ? out : in;
        out += 128;
    }
    if (encrypt && hsrc != NULL) {
        KN_HASH2(0);
        KN_HASH2(1);
        KN_HASH2(2);
        KN_HASH2(3);
        y = kn_reduce(ll, mm, hh);
    }
    vst1q_u8(counter, vreinterpretq_u8_u32(vsetq_lane_u32(
                          __builtin_bswap32(ctr), base, 3)));
    *y_hi = vgetq_lane_u64(vreinterpretq_u64_u8(y), 0);
    *y_lo = vgetq_lane_u64(vreinterpretq_u64_u8(y), 1);
}

#if !defined(KN_EOR3)
/*
 * 窄核（A72/A75 等）的加密版本：4 块一组，轮密钥与 H 全部常驻寄存器。
 * 这类核每拍大约只能完成一条 128 位操作，发射宽度也只有 3，循环里的
 * 每次取表都直接计入周期；多出来的约化反而便宜。
 */
#define KN_R4(r, o0, o1, o2, o3)                                               \
    do {                                                                       \
        KN_AES(b0, k[r]);                                                      \
        o0;                                                                    \
        KN_AES(b1, k[r]);                                                      \
        o1;                                                                    \
        KN_AES(b2, k[r]);                                                      \
        o2;                                                                    \
        KN_AES(b3, k[r]);                                                      \
        o3;                                                                    \
    } while (0)
#define KN_NOP (void)0

KN_INLINE void kn_gcm4(const uint8_t *rk, int nr, uint8_t counter[16],
                       const uint8_t *in, uint8_t *out, size_t nwin,
                       uint64_t *y_hi, uint64_t *y_lo, const uint64_t *ph,
                       const uint64_t *pl)
{
    const uint8x16_t c2 =
        vreinterpretq_u8_u64(vdupq_n_u64(0xc200000000000000ULL));
    uint8x16_t k[14];
    uint8x16_t h4, h3, h2, h1, m43, m34, m21, m12;
    uint8x16_t y = vreinterpretq_u8_u64(
        vcombine_u64(vcreate_u64(*y_hi), vcreate_u64(*y_lo)));
    uint8x16_t c0, c1, c22, c3; /* 待哈希的密文 */
    uint8x16_t b0, b1, b2, b3, ll, mm, hh, m, q0;
    size_t n = nwin * 2u;
    int have = 0, i;
    KN_DECL;

#define KN_LH(e)                                                               \
    vreinterpretq_u8_u64(                                                      \
        vcombine_u64(vcreate_u64(ph[(e) - 1]), vcreate_u64(pl[(e) - 1])))
    h4 = KN_LH(4);
    h3 = KN_LH(3);
    h2 = KN_LH(2);
    h1 = KN_LH(1);
#undef KN_LH
    m43 = veorq_u8(kn_zip1(h4, h3), kn_zip2(h4, h3));
    m21 = veorq_u8(kn_zip1(h2, h1), kn_zip2(h2, h1));
    m34 = vextq_u8(m43, m43, 8);
    m12 = vextq_u8(m21, m21, 8);
    for (i = 0; i < nr - 1; i++)
        k[i] = vld1q_u8(rk + i * 16);
    c0 = c1 = c22 = c3 = ll = mm = hh = vdupq_n_u8(0);

    while (n-- > 0) {
        KN_CTR(b0, 0);
        KN_CTR(b1, 1);
        KN_CTR(b2, 2);
        KN_CTR(b3, 3);
        ctr += 4u;
        if (have) {
            KN_R4(0, c0 = vrev64q_u8(c0), c1 = vrev64q_u8(c1),
                  c22 = vrev64q_u8(c22), c3 = vrev64q_u8(c3));
            KN_R4(1, c0 = veorq_u8(c0, y), hh = kn_pmull(c1, h3),
                  ll = kn_pmull2(c1, h3), m = kn_mid(c1));
            KN_R4(2, mm = kn_pmull(m, m34), q0 = kn_pmull(c0, h4),
                  hh = veorq_u8(hh, q0), q0 = kn_pmull2(c0, h4));
            KN_R4(3, ll = veorq_u8(ll, q0), m = kn_mid(c0),
                  q0 = kn_pmull(m, m43), mm = veorq_u8(mm, q0));
            KN_R4(4, q0 = kn_pmull(c22, h2), hh = veorq_u8(hh, q0),
                  q0 = kn_pmull2(c22, h2), ll = veorq_u8(ll, q0));
            KN_R4(5, m = kn_mid(c22), q0 = kn_pmull(m, m21),
                  mm = veorq_u8(mm, q0), q0 = kn_pmull(c3, h1));
            KN_R4(6, hh = veorq_u8(hh, q0), q0 = kn_pmull2(c3, h1),
                  ll = veorq_u8(ll, q0), m = kn_mid(c3));
            KN_R4(7, q0 = kn_pmull(m, m12); mm = veorq_u8(mm, q0),
                  mm = veorq_u8(mm, hh); mm = veorq_u8(mm, ll),
                  q0 = kn_pmull(ll, c2),
                  mm = veorq_u8(mm, vextq_u8(ll, ll, 8)));
            KN_R4(8, mm = veorq_u8(mm, q0), q0 = kn_pmull(mm, c2),
                  hh = veorq_u8(hh, vextq_u8(mm, mm, 8)),
                  hh = veorq_u8(hh, q0);
                  y = vextq_u8(hh, hh, 8));
        } else {
            for (i = 0; i < 9; i++)
                KN_R4(i, KN_NOP, KN_NOP, KN_NOP, KN_NOP);
        }
        for (i = 9; i < nr - 1; i++)
            KN_R4(i, KN_NOP, KN_NOP, KN_NOP, KN_NOP);
        KN_LAST(b0, 0);
        KN_LAST(b1, 1);
        KN_LAST(b2, 2);
        KN_LAST(b3, 3);
        vst1q_u8(out, b0);
        vst1q_u8(out + 16, b1);
        vst1q_u8(out + 32, b2);
        vst1q_u8(out + 48, b3);
        c0 = b0;
        c1 = b1;
        c22 = b2;
        c3 = b3;
        have = 1;
        in += 64;
        out += 64;
    }
    if (have) {
        c0 = veorq_u8(vrev64q_u8(c0), y);
        c1 = vrev64q_u8(c1);
        c22 = vrev64q_u8(c22);
        c3 = vrev64q_u8(c3);
        hh = veorq_u8(veorq_u8(kn_pmull(c0, h4), kn_pmull(c1, h3)),
                      veorq_u8(kn_pmull(c22, h2), kn_pmull(c3, h1)));
        ll = veorq_u8(veorq_u8(kn_pmull2(c0, h4), kn_pmull2(c1, h3)),
                      veorq_u8(kn_pmull2(c22, h2), kn_pmull2(c3, h1)));
        mm = veorq_u8(
            veorq_u8(kn_pmull(kn_mid(c0), m43), kn_pmull(kn_mid(c1), m34)),
            veorq_u8(kn_pmull(kn_mid(c22), m21), kn_pmull(kn_mid(c3), m12)));
        y = kn_reduce(ll, mm, hh);
    }
    vst1q_u8(counter, vreinterpretq_u8_u32(vsetq_lane_u32(
                          __builtin_bswap32(ctr), base, 3)));
    *y_hi = vgetq_lane_u64(vreinterpretq_u64_u8(y), 0);
    *y_lo = vgetq_lane_u64(vreinterpretq_u64_u8(y), 1);
}
#define KN_ENC(n)                                                              \
    kn_gcm4(rk, n, counter, in, out, nwin, y_hi, y_lo, ph, pl)
#else
#define KN_ENC(n)                                                              \
    kn_gcm(rk, n, counter, in, out, nwin, y_hi, y_lo, ph, pl, 1)
#endif
#define KN_DEC(n)                                                              \
    kn_gcm(rk, n, counter, in, out, nwin, y_hi, y_lo, ph, pl, 0)

void KN_NAME(cl_aes_arm_ctr32_kernel)(const uint8_t *rk, int nr,
                                      uint8_t counter[16], const uint8_t *in,
                                      uint8_t *out, size_t nwin)
{
    if (nr == 10)
        kn_ctr32(rk, 10, counter, in, out, nwin);
    else if (nr == 12)
        kn_ctr32(rk, 12, counter, in, out, nwin);
    else
        kn_ctr32(rk, 14, counter, in, out, nwin);
}

void KN_NAME(cl_aes_arm_gcm_kernel)(const uint8_t *rk, int nr,
                                    uint8_t counter[16], const uint8_t *in,
                                    uint8_t *out, size_t nwin, uint64_t *y_hi,
                                    uint64_t *y_lo, const uint64_t *ph,
                                    const uint64_t *pl, int encrypt)
{
    if (nr == 10) {
        if (encrypt)
            KN_ENC(10);
        else
            KN_DEC(10);
    } else if (nr == 12) {
        if (encrypt)
            KN_ENC(12);
        else
            KN_DEC(12);
    } else {
        if (encrypt)
            KN_ENC(14);
        else
            KN_DEC(14);
    }
}
