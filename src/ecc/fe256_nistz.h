#ifndef CRYPTOLIB_FE256_NISTZ_H
#define CRYPTOLIB_FE256_NISTZ_H

/*
 * OpenSSL 系 ecp_nistz256 armv8 点运算 / 固定基表（Apache-2.0）。
 * 定义 CRYPTOLIB_FE256_NISTZ_ASM 时启用。
 */
#include <stdint.h>

#if defined(__aarch64__) && defined(CRYPTOLIB_FE256_NISTZ_ASM)

typedef struct {
    uint64_t X[4];
    uint64_t Y[4];
    uint64_t Z[4];
} ClNistzPoint;

typedef struct {
    uint64_t X[4];
    uint64_t Y[4];
} ClNistzAffine;

typedef ClNistzAffine ClNistzPrecompRow[64];

extern const ClNistzPrecompRow cl_ecp_nistz256_precomputed[37];

void cl_ecp_nistz256_mul_mont(uint64_t r[4], const uint64_t a[4],
                              const uint64_t b[4]);
void cl_ecp_nistz256_sqr_mont(uint64_t r[4], const uint64_t a[4]);
void cl_ecp_nistz256_add(uint64_t r[4], const uint64_t a[4],
                         const uint64_t b[4]);
void cl_ecp_nistz256_sub(uint64_t r[4], const uint64_t a[4],
                         const uint64_t b[4]);
void cl_ecp_nistz256_neg(uint64_t r[4], const uint64_t a[4]);
void cl_ecp_nistz256_from_mont(uint64_t r[4], const uint64_t a[4]);
void cl_ecp_nistz256_to_mont(uint64_t r[4], const uint64_t a[4]);
void cl_ecp_nistz256_ord_mul_mont(uint64_t r[4], const uint64_t a[4],
                                  const uint64_t b[4]);
void cl_ecp_nistz256_ord_sqr_mont(uint64_t r[4], const uint64_t a[4], int n);
void cl_ecp_nistz256_point_double(ClNistzPoint *r, const ClNistzPoint *a);
void cl_ecp_nistz256_point_add(ClNistzPoint *r, const ClNistzPoint *a,
                               const ClNistzPoint *b);
void cl_ecp_nistz256_point_add_affine(ClNistzPoint *r, const ClNistzPoint *a,
                                      const ClNistzAffine *b);
void cl_ecp_nistz256_gather_w7(ClNistzAffine *val,
                               const ClNistzAffine *in_t, int idx);

/* out = k·G（Jacobian / Montgomery 域坐标） */
int fe256_nistz_scalarmult_base(uint64_t out_x[4], uint64_t out_y[4],
                                uint64_t out_z[4], const uint32_t *k_limbs,
                                int k_n);

#define FE256_NISTZ 1
#else
#define FE256_NISTZ 0
#endif

#endif /* CRYPTOLIB_FE256_NISTZ_H */
