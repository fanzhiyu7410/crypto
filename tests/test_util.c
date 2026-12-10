#include "test_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#define TU_MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#include <sys/types.h>
#define TU_MKDIR(p) mkdir((p), 0755)
#endif

#ifndef CRYPTOLIB_TEST_TMP_DIR
#define CRYPTOLIB_TEST_TMP_DIR "tmp"
#endif

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int tu_hex_decode(const char *hex, uint8_t *out, size_t cap, size_t *out_len)
{
    size_t n = 0;
    int hi = -1;
    int digits = 0;
    const char *p;

    if (hex == NULL || out_len == NULL)
        return -1;

    /* 先统计有效十六进制位数, 奇数位时在最前面补一个 0 */
    for (p = hex; *p != '\0'; p++) {
        if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' ||
            *p == ':')
            continue;
        if (hex_nibble(*p) < 0)
            return -1;
        digits++;
    }
    if ((digits & 1) != 0)
        hi = 0;

    for (; *hex != '\0'; hex++) {
        int v;
        if (*hex == ' ' || *hex == '\t' || *hex == '\r' || *hex == '\n' ||
            *hex == ':')
            continue;
        v = hex_nibble(*hex);
        if (hi < 0) {
            hi = v;
        } else {
            if (n >= cap)
                return -1;
            out[n++] = (uint8_t)((hi << 4) | v);
            hi = -1;
        }
    }
    if (hi >= 0)
        return -1;
    *out_len = n;
    return 0;
}

char *tu_hex_encode(const uint8_t *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; i++) {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0x0f];
    }
    out[len * 2] = '\0';
    return out;
}

int tu_read_file(const char *path, uint8_t **buf, size_t *len)
{
    FILE *fp;
    long size;
    uint8_t *data;

    if (path == NULL || buf == NULL || len == NULL)
        return -1;

    fp = fopen(path, "rb");
    if (fp == NULL)
        return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    size = ftell(fp);
    if (size < 0) {
        fclose(fp);
        return -1;
    }
    rewind(fp);
    data = (uint8_t *)malloc((size_t)size + 1);
    if (data == NULL) {
        fclose(fp);
        return -1;
    }
    if (size > 0 && fread(data, 1, (size_t)size, fp) != (size_t)size) {
        free(data);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    data[size] = 0;
    *buf = data;
    *len = (size_t)size;
    return 0;
}

int tu_write_file(const char *path, const void *data, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (fp == NULL)
        return -1;
    if (len > 0 && fwrite(data, 1, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0)
        return -1;
    return 0;
}

const char *tu_tmp_path(const char *name)
{
    static char path[1024];
    snprintf(path, sizeof(path), "%s/%s", CRYPTOLIB_TEST_TMP_DIR, name);
    return path;
}

int tu_run(const char *cmd)
{
    int rc;
    if (cmd == NULL)
        return 0;
    rc = system(cmd);
    return rc == 0;
}

int tu_has_openssl(void)
{
    static int cached = -1;
    if (cached < 0) {
        const char *out = tu_tmp_path("openssl_probe.txt");
        char cmd[1200];
        snprintf(cmd, sizeof(cmd),
                 "openssl version > \"%s\" 2>&1", out);
        cached = tu_run(cmd) ? 1 : 0;
    }
    return cached;
}

int tu_files_equal(const char *a, const char *b)
{
    uint8_t *da = NULL, *db = NULL;
    size_t la = 0, lb = 0;
    int equal = 0;

    if (tu_read_file(a, &da, &la) == 0 && tu_read_file(b, &db, &lb) == 0) {
        equal = (la == lb) && (la == 0 || memcmp(da, db, la) == 0);
    }
    free(da);
    free(db);
    return equal;
}

/* 供测试入口调用, 确保临时目录存在 */
int tu_init(void)
{
    TU_MKDIR(CRYPTOLIB_TEST_TMP_DIR);
    return 0;
}
