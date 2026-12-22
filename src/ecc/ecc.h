#ifndef CRYPTOLIB_ECC_H
#define CRYPTOLIB_ECC_H

#include <stddef.h>
#include <stdint.h>

#include "cryptolib.h"
#include "bignum/bignum.h"

#define ECC_MAX_FIELD 66

typedef struct {
    Bn x, y, z; /* Jacobian; 无穷远点 z=0；坐标为普通域表示 */
} EccPoint;

typedef struct {
    const char *name;
    AsymmetricAlgorithm algorithm;
    uint32_t bits;
    size_t field_len; /* 32 / 48 / 66 */
    Bn p, a, b, gx, gy, n;
    Mont field_mont; /* 素数域 Montgomery */
    Mont order_mont; /* 曲线阶 n 的 Montgomery（标量运算） */
    Bn mont_a;       /* a 的 Montgomery 形式 */
    int a_is_minus3; /* NIST/SM2 常见 a≡-3 (mod p) */
    /* 固定基 G 的 5-bit 窗口表（Montgomery Jacobian）：i*G, i=0..31 */
    EccPoint g_win[32];
    int g_win_ready;
} EccCurve;

typedef struct {
    const EccCurve *curve;
    Bn d;
    EccPoint pub;
    int has_private;
    /* 公钥的验签 comb 表（按下标直接取，只用于公开标量），惰性构建 */
    void *fe_comb;
    /* 公钥的常数时间表（取项时扫整行，用于秘密标量），惰性构建 */
    void *fe_ct_tab;
    /* SM2 签名缓存 (1+d)^{-1} mod n，大端 32 字节。私钥材料，由 fe256 填写。 */
    uint8_t sm2_inv_1pd[32];
    int sm2_inv_ready;
    /* 生成或导入时已确认公钥在曲线上，KAP 可跳过 ecc_point_on_curve。 */
    int pub_valid;
    /* ZA = SM3(ENTL||ID||a||b||G||P)，按 (公钥, ID) 缓存。ID 长于 64 字节不缓存。 */
    uint8_t sm2_za[32];
    uint8_t sm2_za_id[64];
    uint32_t sm2_za_id_len;
    int sm2_za_ready;
    /* 作为临时基点用过一次后，下次再复用才建 fe_ct_tab。 */
    int fe_var_seen;
} EccKey;

const EccCurve *ecc_curve_by_algorithm(AsymmetricAlgorithm algorithm);
const EccCurve *ecc_curve_by_bits(uint32_t bits);
int ecc_build_g_window(EccCurve *c);

void ecc_point_set_infinity(EccPoint *p);
int ecc_point_is_infinity(const EccPoint *p);
int ecc_point_from_affine(EccPoint *out, const Bn *x, const Bn *y,
                          const EccCurve *curve);
int ecc_point_to_affine(Bn *x, Bn *y, const EccPoint *p, const EccCurve *curve);
int ecc_point_on_curve(const Bn *x, const Bn *y, const EccCurve *curve);
int ecc_point_double(EccPoint *r, const EccPoint *p, const EccCurve *curve);
int ecc_point_add(EccPoint *r, const EccPoint *p, const EccPoint *q,
                  const EccCurve *curve);
int ecc_point_mul(EccPoint *r, const Bn *k, const EccPoint *p,
                  const EccCurve *curve);
int ecc_point_mul_g(EccPoint *r, const Bn *k, const EccCurve *curve);
/* r = k1*P1 + k2*P2（Shamir 交织，用于验签） */
int ecc_point_mul2(EccPoint *r, const Bn *k1, const EccPoint *p1,
                   const Bn *k2, const EccPoint *p2, const EccCurve *curve);

int ecc_generate(EccKey *key, AsymmetricAlgorithm algorithm);
void ecc_key_clear(EccKey *key);
int ecc_import_blob(const CryptoEccKeyBlob *blob, EccKey *key);
int ecc_export_blob(const EccKey *key, int is_private, CryptoEccKeyBlob *blob);

int ecc_sign(const EccKey *key, DigestAlgorithm digest,
             const uint8_t *msg, size_t msg_len,
             uint8_t *sig, size_t sig_cap, size_t *sig_len);
int ecc_verify(const EccKey *key, DigestAlgorithm digest,
               const uint8_t *msg, size_t msg_len,
               const uint8_t *sig, size_t sig_len);
int ecc_agree(const EccKey *my_private, const EccKey *peer_public,
              uint8_t *secret, size_t secret_cap, size_t *secret_len);

#endif /* CRYPTOLIB_ECC_H */
