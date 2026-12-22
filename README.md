# cryptolib

纯 C11 实现、零第三方运行时依赖的密码算法库。目标是**用一套参数化内核覆盖一类算法**，
对外只暴露少量入口函数，通过枚举与参数结构体选择算法、尺寸、模式和填充方式。

## 已实现能力

| 类别 | 算法 |
| --- | --- |
| 摘要 | MD5、SHA-1、SHA-224/256/384/512、SHA-512/224、SHA-512/256、SHA3-224/256/384/512、SM3；流式 API |
| MAC / KDF | HMAC（含流式）、PBKDF2、HKDF |
| 对称加密 | AES-128/192/256、SM4；ECB/CBC/CTR/GCM；PKCS#7；流式 API（含 GCM AAD） |
| 非对称 | RSA-1024/2048/3072/4096；ECDSA P-256/P-384/P-521；SM2；Ed25519 |
| 签名填充 | PKCS#1 v1.5、PSS、ECDSA/SM2/Ed25519（原始字节，不做 DER） |
| 加密填充 | PKCS#1 v1.5、OAEP；SM2（默认 C1C3C2） |
| 密钥协商 | ECDH；SM2 简化 ECDH（`crypto_agree`）与完整交换 GB/T 32918.3（`crypto_sm2_exchange`）；X25519 |
| 密钥编码 | 仅原始分量（大端）；不做 ASN.1/PEM，由集成方编排 |
| 其他 | 密码学安全随机数、密钥清零 |

## 接口风格

```c
/* 摘要：一次性或流式（init → update* → final → free） */
crypto_digest(DigestSHA256, data, len, out, sizeof(out), &out_len);

CryptoDigest *d;
crypto_digest_init(&d, DigestSHA256);
crypto_digest_update(d, chunk, chunk_len);
crypto_digest_final(d, out, sizeof(out), &out_len);
crypto_digest_free(d);

/* 对称：算法 + 参数结构体 + 密钥；模式/填充/IV/AAD 都在参数里 */
CipherParams p;
crypto_cipher_params_init(&p);      /* 默认 ECB + PKCS7 */
p.mode = CipherModeCBC;
p.iv = iv; p.iv_len = 16;
crypto_cipher_encrypt(SymmetricAES256, &p, key, 32, in, in_len,
                      out, out_cap, &out_len, NULL, 0, NULL);

/* 非对称：密钥是不透明对象，签名/加密参数独立 */
crypto_key_generate(AsymmetricRSA2048, 0, &key);
crypto_sign(key, &sign_params, msg, msg_len, sig, sizeof(sig), &sig_len);
```

## 构建

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure

# 性能对照请用 Release；Debug 吞吐会差数倍以上
# bench_hw [bulk_bytes [rounds]]；摘要/HMAC 默认 24 轮（降低 SHA-NI 短时噪声）
cmake --build build --target bench_hw
./build/examples/bench_hw
```

同机 OpenSSL × cryptolib 对照与优化方案：

| 平台 | 基准测试 | 优化方案 |
| --- | --- | --- |
| Windows / x86-64 | [基准测试windows](docs/基准测试windows.md) | [优化方案windows](docs/优化方案windows.md) |
| Android / arm64 | [基准测试android](docs/基准测试android.md) | [优化方案android](docs/优化方案android.md) |
| macOS / Apple Silicon | [基准测试macOS](docs/基准测试macOS.md) | [优化方案macOS](docs/优化方案macOS.md) |

Windows + MinGW、Linux（x86-64 / arm64）、macOS（Apple Silicon）由 CI 验证，Android arm64 由真机验证。需要 OpenSSL 命令行工具用于交叉验证测试
（测试会自动跳过不可用的互通用例）。

```bash
# 安装（生成 cryptolib::cryptolib CMake 包）
cmake --install build --prefix /path/to/prefix
```

示例程序（`CRYPTOLIB_BUILD_EXAMPLES=ON`，默认开启）：
`example_digest`、`example_sign`、`example_cipher`、`example_agree`。

## 目录结构

```
include/cryptolib.h   唯一公共头文件
src/common            端序、清零、十六进制、随机数、错误码
src/digest            摘要内核
src/mac               HMAC / PBKDF2 / HKDF
src/symmetric         AES / SM4 / 分组模式 / GCM / PKCS#7
src/bignum            大数运算、模幂、素性检测
src/rsa               RSA 密钥、PKCS#1 v1.5、PSS、OAEP、原始分量编解码
src/ecc               NIST 曲线、ECDSA、ECDH
src/sm2               SM2 签名/加密/协商
src/curve25519        Ed25519 签名 / X25519 协商
src/api               公共接口适配层
tests                 单元测试、OpenSSL 交叉验证
tests/data            测试向量
docs                  需求、架构、详细设计文档
examples              最小示例
```

## 文档

- [需求分析](docs/需求分析.md)
- [架构设计](docs/架构设计.md)
- [详细设计](docs/详细设计.md)

## 安全声明

本库为教学与工程实践用途的自研实现，已通过标准测试向量与 OpenSSL 互通验证，
但**未经独立安全审计**。生产环境中处理高价值资产时，建议使用经过审计的成熟库。
MD5、SHA-1、RSA-1024 仅为兼容性保留，不应在新系统中使用。

## 性能说明

在 x86/x64 上运行时探测 CPU 特性，支持则启用加速路径，否则回退纯 C（不改变公共 API）：

| 能力 | 覆盖 |
| --- | --- |
| AES-NI | AES 加解密块 |
| SHA-NI | SHA-256 压缩 |
| PCLMULQDQ | GCM GHASH |
| 软件优化 | SM4 T 表；Montgomery 定宽展开 + 常数时间固定窗口模幂；ECC/SM2 为 Jacobian+域 Montgomery+窗口标量乘（OpenSSL 同类思路，自研实现） |

完整基准（摘要/MAC/AES·SM4/RSA/ECC/SM2/Ed25519/X25519；默认 8 MiB）：

```bash
cmake --build build --target bench_hw
./build/examples/bench_hw          # optional: bench_hw 16777216
```

输出为 ASCII，避免 Windows 控制台中文乱码。有加速的项会对比 software vs HW/SIMD。
