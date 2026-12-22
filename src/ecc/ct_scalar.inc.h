/*
 * 常数时间标量乘。由 fe256.c / fe384.c / fe521.c 在域与点运算之后包含一次，
 * 包含前需定义：
 *   CT_LIMBS   标量的 u64 肢数
 *   CTG_W      固定基窗宽（不超过 8）
 *   CTG_NWIN   固定基窗口数，CTG_W·CTG_NWIN 不小于阶的位长
 *   CTV_NWIN   可变基窗口数（窗宽 5）
 *   CTK_R      公钥缓存表的行距（CTV_NWIN 能被它整除）
 *
 * 标量先化成奇数 k'（k 为偶数时取 n-k，最后把结果取反），再写成 nwin 个
 * 非零奇数 digit ∈ [-(2^w-1), 2^w-1]。这样每个窗口都恰好做一次加法，
 * 既不会跳过零窗，也不会在中途出现无穷远点；运算序列只由曲线决定。
 *
 * 表的第 j 行是 (2m+1)·2^(w·r·j)·P，m = 0..2^(w-1)-1。取表项时扫完整行。
 * r = 1 时没有倍点（固定基），r = nwin 时只有一行（一次性基点）。
 */

enum {
    CTV_W = 5,
    CTV_TAB = 1 << (CTV_W - 1),
    CTK_ROWS = CTV_NWIN / CTK_R
};

typedef struct {
    Affine tab[CTK_ROWS][CTV_TAB];
} FeCtKeyTab;

_Static_assert(CTV_NWIN % CTK_R == 0, "行距必须整除窗口数");

/* mask 全 1 时 r = a，全 0 时 r 不变 */
FE_ALWAYS_INLINE void fe_cmov(Fe *r, const Fe *a, uint64_t mask)
{
    int i;

    for (i = 0; i < CT_LIMBS; i++)
        r->v[i] ^= (r->v[i] ^ a->v[i]) & mask;
}

/* 写出 rows 行仿射表项。基点公开，这里不要求常数时间。 */
static int ct_build(Affine *out, const Jac *base, int w, int rows, int r,
                    const FeCtx *c)
{
    const int half = 1 << (w - 1);
    const size_t total = (size_t)rows * (size_t)half;
    Jac local[CTV_TAB];
    Jac *t = local;
    Jac b = *base, twop, tmp;
    size_t i;
    int j, m, rc = -1;

    if (total > CTV_TAB) {
        t = (Jac *)malloc(total * sizeof(*t));
        if (t == NULL)
            return -1;
    }
    for (j = 0; j < rows; j++) {
        Jac *row = t + (size_t)j * (size_t)half;

        if (j > 0) {
            for (m = 0; m < w * r; m++) {
                jac_dbl(&tmp, &b, c);
                b = tmp;
            }
        }
        jac_dbl(&twop, &b, c);
        row[0] = b;
        for (m = 1; m < half; m++)
            jac_add(&row[m], &row[m - 1], &twop, c);
    }
    if (batch_affine(t, (int)total, c) == 0) {
        for (i = 0; i < total; i++) {
            out[i].x = t[i].x;
            out[i].y = t[i].y;
        }
        rc = 0;
    }
    if (t != local)
        free(t);
    return rc;
}

/*
 * 把 k 化成奇数并切成窗口：win[i] 的最高位为 1 表示正 digit。
 * 返回掩码：全 1 表示实际用的是 n-k，结果需要取反。
 */
static uint64_t ct_recode(uint8_t *win, const Bn *k, int w, int nwin,
                          const EccCurve *curve)
{
    uint64_t v[CT_LIMBS + 1], t[CT_LIMBS + 1];
    const uint64_t wmask = ((uint64_t)1 << w) - 1u;
    const int top = w * nwin - 1;
    Fe kf, nf;
    uint64_t borrow = 0, even;
    int i;

    fe_from_bn(&kf, k);
    fe_from_bn(&nf, &curve->n);
    for (i = 0; i < CT_LIMBS; i++) {
        unsigned __int128 s = (unsigned __int128)nf.v[i] - kf.v[i] - borrow;

        t[i] = (uint64_t)s;
        borrow = (uint64_t)(s >> 64) & 1u;
    }
    even = cl_ct_mask((kf.v[0] & 1u) ^ 1u);
    for (i = 0; i < CT_LIMBS; i++)
        v[i] = kf.v[i] ^ ((kf.v[i] ^ t[i]) & even);
    v[CT_LIMBS] = 0;

    /* t = (k' >> 1) + 2^(w·nwin-1)；k' >> 1 够不到该位，或上去即可 */
    for (i = 0; i < CT_LIMBS; i++)
        t[i] = (v[i] >> 1) | (v[i + 1] << 63);
    t[CT_LIMBS] = 0;
    t[top / 64] |= (uint64_t)1 << (top % 64);

    for (i = 0; i < nwin; i++) {
        const int pos = i * w;
        const int limb = pos / 64, sh = pos % 64;
        uint64_t x = t[limb] >> sh;

        if (sh + w > 64)
            x |= t[limb + 1] << (64 - sh);
        win[i] = (uint8_t)(x & wmask);
    }
    cl_secure_zero(&kf, sizeof(kf));
    cl_secure_zero(v, sizeof(v));
    cl_secure_zero(t, sizeof(t));
    return even;
}

/* out = k·P，表的含义见文件头。k ≡ 0 时得到无穷远点。 */
static int ct_mul(Jac *out, const Bn *k, const Affine *tab, int w, int nwin,
                  int r, const EccCurve *curve, const FeCtx *c)
{
    const int half = 1 << (w - 1);
    uint8_t win[CTG_NWIN > CTV_NWIN ? CTG_NWIN : CTV_NWIN];
    Jac a, b, *cur = &a, *nxt = &b, *swp;
    Affine sel;
    Bn kred;
    Fe ny;
    uint64_t neg;
    int s, j, d, started = 0;

    /* 本库产生的私钥与 nonce 都小于 n；只有外部传入的超范围标量才约减 */
    if (!bn_ct_lt(k, &curve->n)) {
        if (bn_mod(&kred, k, &curve->n) != 0)
            return CryptoErrInternal;
        k = &kred;
    }
    neg = ct_recode(win, k, w, nwin, curve);

    jac_inf(cur);
    for (s = r - 1; s >= 0; s--) {
        if (started) {
            for (d = 0; d < w; d++) {
                jac_dbl(nxt, cur, c);
                swp = cur;
                cur = nxt;
                nxt = swp;
            }
        }
        for (j = 0; j * r + s < nwin; j++) {
            const uint64_t t = win[j * r + s];
            const uint64_t minus = cl_ct_mask((t >> (w - 1)) ^ 1u);
            const uint32_t idx =
                (uint32_t)((t ^ minus) & (uint64_t)(half - 1));

            cl_ct_select(&sel, tab + (size_t)j * (size_t)half, sizeof(sel),
                         (uint32_t)half, idx);
            fe_neg(&ny, &sel.y, c);
            fe_cmov(&sel.y, &ny, minus);
            if (!started) {
                cur->x = sel.x;
                cur->y = sel.y;
                cur->z = *(const Fe *)c->one;
                started = 1;
                continue;
            }
            jac_add_mixed_xy(nxt, cur, &sel.x, &sel.y, c);
            swp = cur;
            cur = nxt;
            nxt = swp;
        }
    }
    fe_neg(&ny, &cur->y, c);
    fe_cmov(&cur->y, &ny, neg);
    *out = *cur;

    if (k == &kred)
        cl_secure_zero(&kred, sizeof(kred));
    cl_secure_zero(win, sizeof(win));
    cl_secure_zero(&a, sizeof(a));
    cl_secure_zero(&b, sizeof(b));
    cl_secure_zero(&sel, sizeof(sel));
    cl_secure_zero(&ny, sizeof(ny));
    return CryptoOK;
}

/* 一次性基点：现建一行 16 项 */
static int ct_mul_once(Jac *out, const Bn *k, const EccPoint *p,
                       const EccCurve *curve, const FeCtx *c)
{
    Affine tab[CTV_TAB];
    Jac base;

    if (load_affine_mont(&base, p, curve, c) != 0 ||
        ct_build(tab, &base, CTV_W, 1, CTV_NWIN, c) != 0)
        return CryptoErrInternal;
    return ct_mul(out, k, tab, CTV_W, CTV_NWIN, CTV_NWIN, curve, c);
}

/* 返回公钥的常数时间表；构建失败返回 NULL，调用方退回一次性表。 */
static const FeCtKeyTab *key_ct_get(const EccKey *peer, const EccCurve *curve,
                                    const FeCtx *c)
{
    EccKey *mut = (EccKey *)peer; /* 惰性缓存不改变公钥语义 */
    FeCtKeyTab *tab;
    Jac base;

    if (peer == NULL || peer->curve != curve ||
        ecc_point_is_infinity(&peer->pub))
        return NULL;

    key_comb_lock();
    tab = (FeCtKeyTab *)peer->fe_ct_tab;
    if (tab == NULL) {
        tab = (FeCtKeyTab *)malloc(sizeof(*tab));
        if (tab != NULL &&
            (load_affine_mont(&base, &peer->pub, curve, c) != 0 ||
             ct_build(&tab->tab[0][0], &base, CTV_W, CTK_ROWS, CTK_R, c) !=
                 0)) {
            free(tab);
            tab = NULL;
        }
        mut->fe_ct_tab = tab;
    }
    key_comb_unlock();
    return tab;
}

static int ct_mul_key(Jac *out, const Bn *k, const EccKey *peer,
                      const EccCurve *curve, const FeCtx *c)
{
    const FeCtKeyTab *tab = key_ct_get(peer, curve, c);

    if (tab == NULL)
        return ct_mul_once(out, k, &peer->pub, curve, c);
    return ct_mul(out, k, &tab->tab[0][0], CTV_W, CTV_NWIN, CTK_R, curve, c);
}
