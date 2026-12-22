#include "symmetric/cipher_internal.h"
#include "symmetric/gcm_hw.h"
#include "common/common.h"
#include "common/mem.h"

#include <string.h>

typedef struct {
    uint64_t y_hi;
    uint64_t y_lo;
    uint64_t h_hi;
    uint64_t h_lo;
    uint64_t h_pow_hi[CL_GCM_H_POWERS];
    uint64_t h_pow_lo[CL_GCM_H_POWERS];
    uint64_t h_nib_hi[32][16];
    uint64_t h_nib_lo[32][16];
    uint8_t buf[16];
    size_t buf_len;
    int use_clmul;
} GHashCtx;

/* 预计算 32 个 nibble 窗的 16 种组合，热路径 32 次查表 XOR */
static void ghash_soft_tab_init(uint64_t h_hi, uint64_t h_lo,
                                uint64_t nib_hi[32][16],
                                uint64_t nib_lo[32][16])
{
    uint64_t sh_hi[128];
    uint64_t sh_lo[128];
    uint64_t vh = h_hi;
    uint64_t vl = h_lo;
    int i, n, v;

    for (i = 0; i < 128; i++) {
        uint64_t lsb;

        sh_hi[i] = vh;
        sh_lo[i] = vl;
        lsb = vl & 1u;
        vl = (vl >> 1) | (vh << 63);
        vh >>= 1;
        if (lsb)
            vh ^= 0xe100000000000000ULL;
    }

    for (n = 0; n < 32; n++) {
        int base = n * 4;
        for (v = 0; v < 16; v++) {
            uint64_t a = 0;
            uint64_t b = 0;
            int k;
            for (k = 0; k < 4; k++) {
                if ((v >> (3 - k)) & 1) {
                    a ^= sh_hi[base + k];
                    b ^= sh_lo[base + k];
                }
            }
            nib_hi[n][v] = a;
            nib_lo[n][v] = b;
        }
    }
}

static void gf128_mul_tab(uint64_t *z_hi, uint64_t *z_lo, uint64_t x_hi,
                          uint64_t x_lo, uint64_t nib_hi[32][16],
                          uint64_t nib_lo[32][16])
{
    uint64_t zh = 0;
    uint64_t zl = 0;
    int n;

    for (n = 0; n < 32; n++) {
        uint8_t nib;

        if (n < 16)
            nib = (uint8_t)((x_hi >> (60 - 4 * n)) & 0xfu);
        else
            nib = (uint8_t)((x_lo >> (60 - 4 * (n - 16))) & 0xfu);
        zh ^= nib_hi[n][nib];
        zl ^= nib_lo[n][nib];
    }

    *z_hi = zh;
    *z_lo = zl;
}

static void ghash_init(GHashCtx *c, const uint8_t h[16])
{
    memset(c, 0, sizeof(*c));
    c->h_hi = cl_load_be64(h);
    c->h_lo = cl_load_be64(h + 8);
    /* LE 上 BE 字经 set_epi64x 即 Gueron byte-swap 域，无需再 bswap */
    c->use_clmul = cl_gcm_clmul_available();
    if (c->use_clmul)
        cl_gcm_clmul_init_powers(c->h_hi, c->h_lo, c->h_pow_hi, c->h_pow_lo);
    else
        ghash_soft_tab_init(c->h_hi, c->h_lo, c->h_nib_hi, c->h_nib_lo);
}

static void ghash_block(GHashCtx *c, const uint8_t block[16])
{
    uint64_t x_hi = cl_load_be64(block);
    uint64_t x_lo = cl_load_be64(block + 8);

    c->y_hi ^= x_hi;
    c->y_lo ^= x_lo;
    if (c->use_clmul)
        cl_gcm_clmul_mul(&c->y_hi, &c->y_lo, c->h_hi, c->h_lo);
    else
        gf128_mul_tab(&c->y_hi, &c->y_lo, c->y_hi, c->y_lo, c->h_nib_hi,
                      c->h_nib_lo);
}

static void ghash_update(GHashCtx *c, const uint8_t *data, size_t len)
{
    if (c->buf_len == 0 && c->use_clmul && len >= 64) {
        size_t nblocks = len / 16u;
        size_t rem;

        nblocks -= nblocks % 4u;
        if (nblocks > 0) {
            cl_gcm_clmul_update_blocks(&c->y_hi, &c->y_lo, c->h_pow_hi,
                                       c->h_pow_lo, data, nblocks);
            data += nblocks * 16u;
            len -= nblocks * 16u;
        }
        rem = len;
        while (rem >= 16) {
            ghash_block(c, data);
            data += 16;
            rem -= 16;
        }
        len = rem;
    }

    while (len > 0) {
        size_t take = CL_MIN(16 - c->buf_len, len);
        memcpy(c->buf + c->buf_len, data, take);
        c->buf_len += take;
        data += take;
        len -= take;
        if (c->buf_len == 16) {
            ghash_block(c, c->buf);
            c->buf_len = 0;
        }
    }
}

static void ghash_pad(GHashCtx *c)
{
    if (c->buf_len > 0) {
        memset(c->buf + c->buf_len, 0, 16 - c->buf_len);
        ghash_block(c, c->buf);
        c->buf_len = 0;
    }
}

static void ghash_lengths(GHashCtx *c, uint64_t aad_bits, uint64_t ct_bits)
{
    uint8_t block[16];

    ghash_pad(c);
    cl_store_be64(block, aad_bits);
    cl_store_be64(block + 8, ct_bits);
    ghash_block(c, block);
}

static void ghash_result(const GHashCtx *c, uint8_t out[16])
{
    cl_store_be64(out, c->y_hi);
    cl_store_be64(out + 8, c->y_lo);
}

static void inc32(uint8_t counter[16])
{
    int i;
    for (i = 15; i >= 12; i--) {
        if (++counter[i] != 0)
            break;
    }
}

static void compute_j0(const BlockCipherVTable *vt, const void *ctx,
                       const uint8_t h[16], const uint8_t *nonce,
                       size_t nonce_len, uint8_t j0[16])
{
    uint8_t zeros[16];

    if (nonce_len == 12) {
        memcpy(j0, nonce, 12);
        j0[12] = 0;
        j0[13] = 0;
        j0[14] = 0;
        j0[15] = 1;
        return;
    }

    memset(zeros, 0, sizeof(zeros));
    {
        GHashCtx gc;
        uint8_t len_block[16];

        ghash_init(&gc, h);
        ghash_update(&gc, nonce, nonce_len);
        ghash_pad(&gc);
        cl_store_be64(len_block, 0);
        cl_store_be64(len_block + 8, (uint64_t)nonce_len * 8u);
        ghash_block(&gc, len_block);
        ghash_result(&gc, j0);
        cl_secure_zero(&gc, sizeof(gc));
    }
    (void)vt;
    (void)ctx;
}

static void gcm_fill_ctr32(uint8_t *ctrs, uint8_t counter[16], int n)
{
    uint32_t c = cl_load_be32(counter + 12);
    int k;

    for (k = 0; k < n; k++) {
        c++;
        memcpy(ctrs + (size_t)k * 16u, counter, 12);
        cl_store_be32(ctrs + (size_t)k * 16u + 12, c);
    }
    cl_store_be32(counter + 12, c);
}

static void gcm_ctr_crypt(const BlockCipherVTable *vt, const void *ctx,
                          const uint8_t j0[16], uint8_t *buf, size_t len)
{
    uint8_t counter[16];
    uint8_t stream[256];
    size_t off = 0;
    size_t i;

    memcpy(counter, j0, 16);

    if (vt == &aes_vtable &&
        (aes_is_ni((const AesCtx *)ctx) || aes_is_arm((const AesCtx *)ctx))) {
        size_t nblocks = len / 16u;
        if (nblocks > 0) {
            aes_ctr32_xor_blocks((const AesCtx *)ctx, counter, buf, buf,
                                 nblocks);
            off = nblocks * 16u;
        }
    } else if (vt->encrypt_blocks != NULL) {
        while (off + 256 <= len) {
            uint8_t ctrs[256];

            gcm_fill_ctr32(ctrs, counter, 8);
            gcm_fill_ctr32(ctrs + 128, counter, 8);
            vt->encrypt_blocks(ctx, ctrs, stream, 16);
            cl_xor_bytes(buf + off, buf + off, stream, 256);
            off += 256;
            cl_secure_zero(ctrs, sizeof(ctrs));
        }
        while (off + 128 <= len) {
            uint8_t ctrs[128];

            gcm_fill_ctr32(ctrs, counter, 8);
            vt->encrypt_blocks(ctx, ctrs, stream, 8);
            cl_xor_bytes(buf + off, buf + off, stream, 128);
            off += 128;
            cl_secure_zero(ctrs, sizeof(ctrs));
        }
    }

    for (; off < len; off += 16) {
        size_t take = CL_MIN(16, len - off);

        inc32(counter);
        vt->encrypt_block(ctx, counter, stream);
        for (i = 0; i < take; i++)
            buf[off + i] ^= stream[i];
    }
    cl_secure_zero(counter, sizeof(counter));
    cl_secure_zero(stream, sizeof(stream));
}

static int gcm_setup(const BlockCipherVTable *vt, const void *ctx,
                     const uint8_t *nonce, size_t nonce_len,
                     uint8_t h[16], uint8_t j0[16], uint8_t ek_j0[16])
{
    uint8_t zero_block[16];

    if (nonce == NULL || nonce_len == 0)
        return CryptoErrParam;

    memset(zero_block, 0, sizeof(zero_block));
    vt->encrypt_block(ctx, zero_block, h);
    compute_j0(vt, ctx, h, nonce, nonce_len, j0);
    vt->encrypt_block(ctx, j0, ek_j0);
    return CryptoOK;
}

static int tag_len_valid(size_t tag_len)
{
    return tag_len >= 4 && tag_len <= 16;
}

int cl_gcm_encrypt(const BlockCipherVTable *vt, const void *ctx,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *in, size_t in_len,
                   uint8_t *out,
                   uint8_t *tag, size_t tag_len)
{
    uint8_t h[16];
    uint8_t j0[16];
    uint8_t ek_j0[16];
    uint8_t s[16];
    GHashCtx gc;
    int rc;
    size_t i;

    if (tag == NULL || !tag_len_valid(tag_len))
        return CryptoErrParam;
    if (aad == NULL && aad_len != 0)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;

    rc = gcm_setup(vt, ctx, nonce, nonce_len, h, j0, ek_j0);
    if (rc != CryptoOK)
        return rc;

    if (in_len > 0 && out != in)
        memcpy(out, in, in_len);
    gcm_ctr_crypt(vt, ctx, j0, out, in_len);

    ghash_init(&gc, h);
    if (aad_len > 0)
        ghash_update(&gc, aad, aad_len);
    ghash_pad(&gc);
    if (in_len > 0)
        ghash_update(&gc, out, in_len);
    ghash_lengths(&gc, (uint64_t)aad_len * 8u, (uint64_t)in_len * 8u);
    ghash_result(&gc, s);

    for (i = 0; i < tag_len; i++)
        tag[i] = (uint8_t)(s[i] ^ ek_j0[i]);

    cl_secure_zero(h, sizeof(h));
    cl_secure_zero(j0, sizeof(j0));
    cl_secure_zero(ek_j0, sizeof(ek_j0));
    cl_secure_zero(s, sizeof(s));
    cl_secure_zero(&gc, sizeof(gc));
    return CryptoOK;
}

int cl_gcm_decrypt(const BlockCipherVTable *vt, const void *ctx,
                   const uint8_t *nonce, size_t nonce_len,
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *in, size_t in_len,
                   uint8_t *out,
                   const uint8_t *tag, size_t tag_len)
{
    uint8_t h[16];
    uint8_t j0[16];
    uint8_t ek_j0[16];
    uint8_t s[16];
    uint8_t expected[16];
    GHashCtx gc;
    int rc;
    size_t i;
    uint8_t diff = 0;

    if (tag == NULL || !tag_len_valid(tag_len))
        return CryptoErrParam;
    if (aad == NULL && aad_len != 0)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;

    rc = gcm_setup(vt, ctx, nonce, nonce_len, h, j0, ek_j0);
    if (rc != CryptoOK)
        return rc;

    ghash_init(&gc, h);
    if (aad_len > 0)
        ghash_update(&gc, aad, aad_len);
    ghash_pad(&gc);
    if (in_len > 0)
        ghash_update(&gc, in, in_len);
    ghash_lengths(&gc, (uint64_t)aad_len * 8u, (uint64_t)in_len * 8u);
    ghash_result(&gc, s);

    for (i = 0; i < tag_len; i++)
        expected[i] = (uint8_t)(s[i] ^ ek_j0[i]);
    diff = cl_ct_memcmp(expected, tag, tag_len);

    if (in_len > 0 && out != in)
        memcpy(out, in, in_len);
    gcm_ctr_crypt(vt, ctx, j0, out, in_len);

    cl_secure_zero(h, sizeof(h));
    cl_secure_zero(j0, sizeof(j0));
    cl_secure_zero(ek_j0, sizeof(ek_j0));
    cl_secure_zero(s, sizeof(s));
    cl_secure_zero(expected, sizeof(expected));
    cl_secure_zero(&gc, sizeof(gc));

    if (diff != 0) {
        if (in_len > 0)
            cl_secure_zero(out, in_len);
        return CryptoErrAuth;
    }
    return CryptoOK;
}

static void gcm_stream_ghash_block(GcmStream *gs, const uint8_t block[16])
{
    uint64_t x_hi = cl_load_be64(block);
    uint64_t x_lo = cl_load_be64(block + 8);

    gs->y_hi ^= x_hi;
    gs->y_lo ^= x_lo;
    if (gs->use_clmul)
        cl_gcm_clmul_mul(&gs->y_hi, &gs->y_lo, gs->h_hi, gs->h_lo);
    else
        gf128_mul_tab(&gs->y_hi, &gs->y_lo, gs->y_hi, gs->y_lo, gs->h_nib_hi,
                      gs->h_nib_lo);
}

static void gcm_stream_ghash_update(GcmStream *gs, const uint8_t *data,
                                    size_t len)
{
    if (gs->gbuf_len == 0 && gs->use_clmul && len >= 64) {
        size_t nblocks = len / 16u;

        nblocks -= nblocks % 4u;
        if (nblocks > 0) {
            cl_gcm_clmul_update_blocks(&gs->y_hi, &gs->y_lo, gs->h_pow_hi,
                                       gs->h_pow_lo, data, nblocks);
            data += nblocks * 16u;
            len -= nblocks * 16u;
        }
        while (len >= 16) {
            gcm_stream_ghash_block(gs, data);
            data += 16;
            len -= 16;
        }
    }

    while (len > 0) {
        size_t take = CL_MIN(16 - gs->gbuf_len, len);

        memcpy(gs->gbuf + gs->gbuf_len, data, take);
        gs->gbuf_len += take;
        data += take;
        len -= take;
        if (gs->gbuf_len == 16) {
            gcm_stream_ghash_block(gs, gs->gbuf);
            gs->gbuf_len = 0;
        }
    }
}

static void gcm_stream_ghash_pad(GcmStream *gs)
{
    if (gs->gbuf_len > 0) {
        memset(gs->gbuf + gs->gbuf_len, 0, 16 - gs->gbuf_len);
        gcm_stream_ghash_block(gs, gs->gbuf);
        gs->gbuf_len = 0;
    }
}

static void gcm_stream_finish_aad(GcmStream *gs)
{
    if (!gs->aad_done) {
        gcm_stream_ghash_pad(gs);
        gs->aad_done = 1;
    }
}

int cl_gcm_stream_init(GcmStream *gs, const BlockCipherVTable *vt,
                       const void *cipher_ctx,
                       const uint8_t *nonce, size_t nonce_len, int encrypt)
{
    int rc;

    if (gs == NULL || vt == NULL || cipher_ctx == NULL)
        return CryptoErrParam;
    memset(gs, 0, sizeof(*gs));
    gs->vt = vt;
    gs->cipher_ctx = cipher_ctx;
    gs->encrypt = encrypt ? 1 : 0;

    rc = gcm_setup(vt, cipher_ctx, nonce, nonce_len, gs->h, gs->j0, gs->ek_j0);
    if (rc != CryptoOK)
        return rc;

    gs->h_hi = cl_load_be64(gs->h);
    gs->h_lo = cl_load_be64(gs->h + 8);
    gs->use_clmul = cl_gcm_clmul_available();
    if (gs->use_clmul)
        cl_gcm_clmul_init_powers(gs->h_hi, gs->h_lo, gs->h_pow_hi,
                                 gs->h_pow_lo);
    else
        ghash_soft_tab_init(gs->h_hi, gs->h_lo, gs->h_nib_hi, gs->h_nib_lo);
    memcpy(gs->counter, gs->j0, 16);
    return CryptoOK;
}

int cl_gcm_stream_aad(GcmStream *gs, const uint8_t *aad, size_t aad_len)
{
    if (gs == NULL)
        return CryptoErrParam;
    if (gs->started || gs->aad_done)
        return CryptoErrParam;
    if (aad == NULL && aad_len != 0)
        return CryptoErrParam;
    if (aad_len == 0)
        return CryptoOK;
    gcm_stream_ghash_update(gs, aad, aad_len);
    gs->aad_len += aad_len;
    return CryptoOK;
}

int cl_gcm_stream_update(GcmStream *gs, const uint8_t *in, size_t in_len,
                         uint8_t *out)
{
    size_t off = 0;

    if (gs == NULL)
        return CryptoErrParam;
    if (in == NULL && in_len != 0)
        return CryptoErrParam;
    if (in_len > 0 && out == NULL)
        return CryptoErrParam;

    gcm_stream_finish_aad(gs);
    gs->started = 1;

    while (off < in_len) {
        size_t i;

        if (gs->stream_off >= gs->stream_len)
            gs->stream_off = 0;

        /* AES-NI+PCLMUL：CTR32 + GHASH 同批 */
        if (gs->stream_off == 0 && gs->vt == &aes_vtable &&
            aes_is_ni((const AesCtx *)gs->cipher_ctx) && gs->use_clmul &&
            (in_len - off) >= 128) {
            size_t n = cl_gcm_aesni_crypt(
                (const AesCtx *)gs->cipher_ctx, gs->counter, in + off, out + off,
                in_len - off, &gs->y_hi, &gs->y_lo, gs->h_pow_hi, gs->h_pow_lo,
                gs->encrypt);
            if (n > 0) {
                gs->ct_len += n;
                off += n;
                gs->stream_len = 0;
                continue;
            }
        }

        /* ARMv8-AES+PMULL：8 路 CTR32∥GHASH asm；失败再串行 CTR+GHASH */
        if (gs->stream_off == 0 && gs->vt == &aes_vtable &&
            aes_is_arm((const AesCtx *)gs->cipher_ctx) && gs->use_clmul &&
            (in_len - off) >= 128) {
            size_t n = cl_gcm_arm_crypt(
                (const AesCtx *)gs->cipher_ctx, gs->counter, in + off, out + off,
                in_len - off, &gs->y_hi, &gs->y_lo, gs->h_pow_hi, gs->h_pow_lo,
                gs->encrypt);
            if (n > 0) {
                gs->ct_len += n;
                off += n;
                gs->stream_len = 0;
                continue;
            }
        }
        if (gs->stream_off == 0 && gs->vt == &aes_vtable &&
            aes_is_arm((const AesCtx *)gs->cipher_ctx) &&
            (in_len - off) >= 128) {
            size_t nblocks = ((in_len - off) / 16u) & ~(size_t)7u;
            size_t nbytes;

            if (nblocks >= 8u) {
                nbytes = nblocks * 16u;
                if (!gs->encrypt)
                    gcm_stream_ghash_update(gs, in + off, nbytes);
                aes_ctr32_xor_blocks((const AesCtx *)gs->cipher_ctx,
                                     gs->counter, in + off, out + off, nblocks);
                if (gs->encrypt)
                    gcm_stream_ghash_update(gs, out + off, nbytes);
                gs->ct_len += nbytes;
                off += nbytes;
                gs->stream_len = 0;
                continue;
            }
        }

        /* 通用 16/8 路 CTR（SM4 等） */
        if (gs->stream_off == 0 && gs->vt->encrypt_blocks != NULL &&
            (in_len - off) >= 256) {
            uint8_t ctrs[256];

            gcm_fill_ctr32(ctrs, gs->counter, 8);
            gcm_fill_ctr32(ctrs + 128, gs->counter, 8);
            gs->vt->encrypt_blocks(gs->cipher_ctx, ctrs, gs->stream, 16);
            /* 解密先哈希再写出：允许 in == out */
            if (!gs->encrypt)
                gcm_stream_ghash_update(gs, in + off, 256);
            cl_xor_bytes(out + off, in + off, gs->stream, 256);
            if (gs->encrypt)
                gcm_stream_ghash_update(gs, out + off, 256);
            gs->ct_len += 256;
            off += 256;
            gs->stream_len = 0;
            cl_secure_zero(ctrs, sizeof(ctrs));
            continue;
        }
        if (gs->stream_off == 0 && gs->vt->encrypt_blocks != NULL &&
            (in_len - off) >= 128) {
            uint8_t ctrs[128];

            gcm_fill_ctr32(ctrs, gs->counter, 8);
            gs->vt->encrypt_blocks(gs->cipher_ctx, ctrs, gs->stream, 8);
            /* 解密先哈希再写出：允许 in == out */
            if (!gs->encrypt)
                gcm_stream_ghash_update(gs, in + off, 128);
            cl_xor_bytes(out + off, in + off, gs->stream, 128);
            if (gs->encrypt)
                gcm_stream_ghash_update(gs, out + off, 128);
            gs->ct_len += 128;
            off += 128;
            gs->stream_len = 0;
            cl_secure_zero(ctrs, sizeof(ctrs));
            continue;
        }

        if (gs->stream_off == 0) {
            inc32(gs->counter);
            gs->vt->encrypt_block(gs->cipher_ctx, gs->counter, gs->stream);
            gs->stream_len = 16;
        }
        {
            size_t take = CL_MIN(gs->stream_len - gs->stream_off, in_len - off);

            if (!gs->encrypt)
                gcm_stream_ghash_update(gs, in + off, take);
            for (i = 0; i < take; i++)
                out[off + i] =
                    (uint8_t)(in[off + i] ^ gs->stream[gs->stream_off + i]);
            if (gs->encrypt)
                gcm_stream_ghash_update(gs, out + off, take);
            gs->ct_len += take;
            gs->stream_off += take;
            if (gs->stream_off >= gs->stream_len)
                gs->stream_off = 0;
            off += take;
        }
    }
    return CryptoOK;
}

static int gcm_stream_finish_tag(GcmStream *gs, uint8_t *tag_out,
                                 size_t tag_len)
{
    uint8_t s[16];
    uint8_t len_block[16];
    size_t i;

    if (!tag_len_valid(tag_len))
        return CryptoErrParam;

    gcm_stream_finish_aad(gs);
    gcm_stream_ghash_pad(gs);
    cl_store_be64(len_block, gs->aad_len * 8u);
    cl_store_be64(len_block + 8, gs->ct_len * 8u);
    gcm_stream_ghash_block(gs, len_block);
    cl_store_be64(s, gs->y_hi);
    cl_store_be64(s + 8, gs->y_lo);
    for (i = 0; i < tag_len; i++)
        tag_out[i] = (uint8_t)(s[i] ^ gs->ek_j0[i]);
    cl_secure_zero(s, sizeof(s));
    return CryptoOK;
}

int cl_gcm_stream_final_encrypt(GcmStream *gs, uint8_t *tag, size_t tag_len)
{
    if (gs == NULL || tag == NULL)
        return CryptoErrParam;
    return gcm_stream_finish_tag(gs, tag, tag_len);
}

int cl_gcm_stream_final_decrypt(GcmStream *gs, const uint8_t *tag,
                                size_t tag_len)
{
    uint8_t expected[16];
    int rc;

    if (gs == NULL || tag == NULL)
        return CryptoErrParam;
    rc = gcm_stream_finish_tag(gs, expected, tag_len);
    if (rc != CryptoOK)
        return rc;
    if (cl_ct_memcmp(expected, tag, tag_len) != 0) {
        cl_secure_zero(expected, sizeof(expected));
        return CryptoErrAuth;
    }
    cl_secure_zero(expected, sizeof(expected));
    return CryptoOK;
}
