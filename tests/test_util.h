#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stddef.h>
#include <stdint.h>

/* 十六进制字符串 -> 字节; 返回 0 成功, -1 失败 */
int tu_hex_decode(const char *hex, uint8_t *out, size_t cap, size_t *out_len);

/* 字节 -> 十六进制字符串, 写入 out (至少 2*len+1), 返回 out */
char *tu_hex_encode(const uint8_t *data, size_t len, char *out);

/* 读文件, 成功返回 0; *buf 由 malloc 分配, 调用方 free */
int tu_read_file(const char *path, uint8_t **buf, size_t *len);

/* 写文件, 成功返回 0 */
int tu_write_file(const char *path, const void *data, size_t len);

/* 拼接测试临时文件路径, 返回静态缓冲区指针 */
const char *tu_tmp_path(const char *name);

/* 执行命令, 返回是否为 0 (成功) */
int tu_run(const char *cmd);

/* 检测 openssl 命令行是否可用 */
int tu_has_openssl(void);

/* 检测两份文件内容是否相同 */
int tu_files_equal(const char *a, const char *b);

/* 创建测试临时目录 */
int tu_init(void);

#endif /* TEST_UTIL_H */
