#include "test_framework.h"
#include "common/cpu.h"
#include "test_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef CRYPTOLIB_TEST_DATA_DIR
#define CRYPTOLIB_TEST_DATA_DIR "tests/data"
#endif

static DigestAlgorithm digest_from_name(const char *name)
{
    if (strcmp(name, "md5") == 0) return DigestMD5;
    if (strcmp(name, "sha1") == 0) return DigestSHA1;
    if (strcmp(name, "sha224") == 0) return DigestSHA224;
    if (strcmp(name, "sha256") == 0) return DigestSHA256;
    if (strcmp(name, "sha384") == 0) return DigestSHA384;
    if (strcmp(name, "sha512") == 0) return DigestSHA512;
    if (strcmp(name, "sha512-224") == 0) return DigestSHA512_224;
    if (strcmp(name, "sha512-256") == 0) return DigestSHA512_256;
    if (strcmp(name, "sha3-224") == 0) return DigestSHA3_224;
    if (strcmp(name, "sha3-256") == 0) return DigestSHA3_256;
    if (strcmp(name, "sha3-384") == 0) return DigestSHA3_384;
    if (strcmp(name, "sha3-512") == 0) return DigestSHA3_512;
    if (strcmp(name, "sm3") == 0) return DigestSM3;
    return DigestNone;
}

TEST(digest, vectors_file)
{
    char path[1024];
    uint8_t *text = NULL;
    size_t text_len = 0;
    char *line;
    int checked = 0;

    snprintf(path, sizeof(path), "%s/digest_vectors.txt",
             CRYPTOLIB_TEST_DATA_DIR);
    CHECK_MSG(tu_read_file(path, &text, &text_len) == 0, "无法读取摘要向量文件");

    line = (char *)text;
    while (line != NULL && *line != '\0') {
        char *eol = strchr(line, '\n');
        char *p1;
        char *p2;
        char *name;
        char *msg_hex;
        char *digest_hex;
        uint8_t msg[2048];
        uint8_t expected[64];
        uint8_t actual[64];
        size_t msg_len = 0;
        size_t expected_len = 0;
        size_t actual_len = 0;
        DigestAlgorithm algo;

        if (eol != NULL)
            *eol = '\0';
        if (eol != NULL && eol > line && eol[-1] == '\r')
            eol[-1] = '\0';

        if (*line != '#' && *line != '\0') {
            p1 = strchr(line, '|');
            CHECK_MSG(p1 != NULL, "向量文件格式错误: 缺少分隔符");
            *p1 = '\0';
            p2 = strchr(p1 + 1, '|');
            CHECK_MSG(p2 != NULL, "向量文件格式错误: 缺少摘要字段");
            *p2 = '\0';

            name = line;
            msg_hex = p1 + 1;
            digest_hex = p2 + 1;
            algo = digest_from_name(name);
            CHECK_MSG(algo != DigestNone, "未知摘要算法");

            if (strcmp(msg_hex, "-") != 0)
                CHECK_MSG(tu_hex_decode(msg_hex, msg, sizeof(msg), &msg_len) == 0,
                          "消息十六进制解析失败");
            CHECK_MSG(tu_hex_decode(digest_hex, expected, sizeof(expected),
                                    &expected_len) == 0,
                      "摘要十六进制解析失败");
            CHECK_SIZE(expected_len, crypto_digest_size(algo));

            CHECK_OK(crypto_digest(algo, msg, msg_len, actual, sizeof(actual),
                                   &actual_len));
            CHECK_SIZE(actual_len, expected_len);
            CHECK_BUF(expected, actual, expected_len);
            checked++;
        }

        if (eol == NULL)
            break;
        line = eol + 1;
    }

    free(text);
    CHECK(checked >= 80);
}

TEST(digest, sizes)
{
    CHECK_SIZE(crypto_digest_size(DigestMD5), 16);
    CHECK_SIZE(crypto_digest_size(DigestSHA1), 20);
    CHECK_SIZE(crypto_digest_size(DigestSHA224), 28);
    CHECK_SIZE(crypto_digest_size(DigestSHA256), 32);
    CHECK_SIZE(crypto_digest_size(DigestSHA384), 48);
    CHECK_SIZE(crypto_digest_size(DigestSHA512), 64);
    CHECK_SIZE(crypto_digest_size(DigestSHA512_224), 28);
    CHECK_SIZE(crypto_digest_size(DigestSHA512_256), 32);
    CHECK_SIZE(crypto_digest_size(DigestSHA3_224), 28);
    CHECK_SIZE(crypto_digest_size(DigestSHA3_256), 32);
    CHECK_SIZE(crypto_digest_size(DigestSHA3_384), 48);
    CHECK_SIZE(crypto_digest_size(DigestSHA3_512), 64);
    CHECK_SIZE(crypto_digest_size(DigestSM3), 32);

    CHECK_SIZE(crypto_digest_block_size(DigestSHA256), 64);
    CHECK_SIZE(crypto_digest_block_size(DigestSHA512), 128);
    CHECK_SIZE(crypto_digest_block_size(DigestSHA3_256), 136);
    CHECK_SIZE(crypto_digest_block_size(DigestSHA3_512), 72);
    CHECK_SIZE(crypto_digest_block_size(DigestSM3), 64);

    CHECK_SIZE(crypto_digest_size(DigestNone), 0);
    CHECK_SIZE(crypto_digest_block_size(DigestNone), 0);
}

TEST(digest, truncation)
{
    uint8_t md[32];
    uint8_t short_md[8];
    size_t len = 0;

    CHECK_OK(crypto_digest(DigestSHA256, "abc", 3, md, sizeof(md), &len));
    CHECK_SIZE(len, 32);
    CHECK_OK(crypto_digest(DigestSHA256, "abc", 3, short_md,
                           sizeof(short_md), &len));
    CHECK_SIZE(len, 8);
    CHECK_BUF(md, short_md, 8);
}

TEST(digest, empty_input)
{
    uint8_t md[32];
    size_t len = 0;

    CHECK_OK(crypto_digest(DigestSHA256, NULL, 0, md, sizeof(md), &len));
    CHECK_SIZE(len, 32);
}

TEST(digest, invalid_params)
{
    uint8_t md[64];

    CHECK_ERR(crypto_digest(DigestNone, "x", 1, md, sizeof(md), NULL),
              CryptoErrParam);
    CHECK_ERR(crypto_digest(DigestSHA256, NULL, 1, md, sizeof(md), NULL),
              CryptoErrParam);
    CHECK_ERR(crypto_digest(DigestSHA256, "x", 1, NULL, sizeof(md), NULL),
              CryptoErrParam);
    CHECK_ERR(crypto_digest(DigestSHA256, "x", 1, md, 0, NULL),
              CryptoErrParam);
}

TEST(digest, million_a)
{
    static const struct {
        DigestAlgorithm algo;
        const char *hex;
    } cases[] = {
        { DigestMD5,
          "7707d6ae4e027c70eea2a935c2296f21" },
        { DigestSHA1,
          "34aa973cd4c4daa4f61eeb2bdbad27316534016f" },
        { DigestSHA256,
          "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0" },
        { DigestSHA512,
          "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
          "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b" },
        { DigestSM3,
          "c8aaf89429554029e231941a2acc0ad61ff2a5acd8fadd25847a3a732b3b02c3" },
        { DigestSHA3_256,
          "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1" },
    };
    size_t i;
    uint8_t *data = (uint8_t *)malloc(1000000);

    CHECK(data != NULL);
    memset(data, 'a', 1000000);

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t expected[64];
        uint8_t actual[64];
        size_t expected_len = 0;
        size_t actual_len = 0;

        CHECK_OK(tu_hex_decode(cases[i].hex, expected, sizeof(expected),
                               &expected_len));
        CHECK_OK(crypto_digest(cases[i].algo, data, 1000000, actual,
                               sizeof(actual), &actual_len));
        CHECK_SIZE(actual_len, expected_len);
        CHECK_BUF(expected, actual, expected_len);
    }

    free(data);
}

/* 每种摘要 × CPU 特征掩码 × 长度，与软实现对拍；切分点让缓冲残留与多分组路径衔接 */
TEST(digest, all_paths_match_soft)
{
    static const DigestAlgorithm algs[] = {
        DigestSHA1, DigestSHA224, DigestSHA256, DigestSHA384, DigestSHA512,
        DigestSHA3_256, DigestSHA3_512, DigestSM3
    };
    static const uint32_t masks[] = {
        CL_CPU_BMI2, CL_CPU_BMI2 | CL_CPU_AVX2,
        CL_CPU_BMI2 | CL_CPU_AVX2 | CL_CPU_AVX512, 0xFFFFFFFFu
    };
    static uint8_t buf[1500];
    size_t a, m, len, i;

    for (i = 0; i < sizeof(buf); i++)
        buf[i] = (uint8_t)(i * 131u + (i >> 3));

    for (a = 0; a < sizeof(algs) / sizeof(algs[0]); a++) {
        for (len = 0; len + 1 <= sizeof(buf); len += (len < 300 ? 1 : 61)) {
            uint8_t want[64], got[64];
            size_t want_len = 0, got_len = 0;

            cl_cpu_features_override(1, 0);
            CHECK_OK(crypto_digest(algs[a], buf + 1, len, want, sizeof(want),
                                   &want_len));
            for (m = 0; m < sizeof(masks) / sizeof(masks[0]); m++) {
                cl_cpu_features_override(1, masks[m] & cl_cpu_features_native());
                CHECK_OK(crypto_digest(algs[a], buf + 1, len, got, sizeof(got),
                                       &got_len));
                CHECK_SIZE(got_len, want_len);
                CHECK_BUF(want, got, want_len);
            }
        }
    }
    cl_cpu_features_override(0, 0);
}
