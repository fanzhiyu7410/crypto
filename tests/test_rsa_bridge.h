#ifndef TEST_RSA_BRIDGE_H
#define TEST_RSA_BRIDGE_H

#include "cryptolib.h"

/*
 * 仅测试使用: 在测试进程内把原始分量与 OpenSSL PEM 互转。
 * 不属于算法库本身; 算法库保持零 ASN.1。
 */

/* 把本库私钥分量写成 openssl 可读的 PEM 文件 (priv + pub) */
int tu_rsa_write_openssl_pem(const CryptoKey *key,
                             const char *priv_path,
                             const char *pub_path);

/* 从 openssl 生成的 PKCS#1/PKCS#8 PEM 私钥导入本库密钥 */
int tu_rsa_import_openssl_pem(const char *priv_path, CryptoKey **key_out);

#endif /* TEST_RSA_BRIDGE_H */
