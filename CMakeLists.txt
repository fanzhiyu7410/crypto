cmake_minimum_required(VERSION 3.16)
project(cryptolib VERSION 0.3.0 LANGUAGES C)

# 选项必须先于下方汇编源列表声明：否则首次配置时变量未定义，
# .S 不会编入而宏已打开，导致链接失败。
option(CRYPTOLIB_BUILD_TESTS    "构建单元测试" ON)
option(CRYPTOLIB_BUILD_SHARED   "构建动态库" OFF)
option(CRYPTOLIB_BUILD_EXAMPLES "构建示例程序" ON)
option(CRYPTOLIB_SANITIZE       "启用 ASan/UBSan (GCC/Clang)" OFF)
# 用 valgrind 检查私钥运算有没有依赖秘密的分支或下标，见 tests/ctgrind_ecc.c
option(CRYPTOLIB_CTGRIND        "常数时间检查构建（需要 valgrind 头文件）" OFF)
# aarch64：独立 mont_arm64.S 慢于内联 C，默认关；ON 时供 soft vs asm 对比
option(CRYPTOLIB_ARM64_MONT_ASM "启用 aarch64 mont_arm64.S（默认关）" OFF)
# aarch64：OpenSSL 系大宽 mont（RSA-3072/4096 等，默认开）
option(CRYPTOLIB_ARMV8_MONT_ASM "启用 aarch64 armv8_mont_arm64.S（默认开）" ON)
# aarch64：P-256 / SM2 专用 mul_mont 汇编（默认开）
option(CRYPTOLIB_FE256_P256_MONT_ASM "启用 aarch64 fe256_p256_mont_arm64.S（默认开）" ON)
# aarch64：完整 nistz256 点运算 + 固定基表（默认开）
option(CRYPTOLIB_FE256_NISTZ_ASM "启用 aarch64 ecp_nistz256_arm64.S（默认开）" ON)
# aarch64：X25519 fe64 mul/sqr 汇编（默认关；fold 边界与调度仍不及内联 C）
option(CRYPTOLIB_FE64_ARM_ASM "启用 aarch64 x25519_fe64_arm64.S（默认关）" OFF)

# GCC/Clang 用 .S（经 cpp）
set(CRYPTOLIB_ASM_SOURCES "")
set(CRYPTOLIB_ASM_X86 FALSE)
set(CRYPTOLIB_ASM_AARCH64 FALSE)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        enable_language(ASM)
        set(CRYPTOLIB_ASM_X86 TRUE)
        list(APPEND CRYPTOLIB_ASM_SOURCES
            "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sha256_x64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sm3_x64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/keccak_f1600_avx2.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/aesni_ctr_gcm_x64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/aesni_ecb_cbc_x64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/sm4_x64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/bignum/mont_x64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/bignum/mont_1024_x64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/bignum/mont_2048_x64.S")
    endif()
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$" OR ANDROID_ABI STREQUAL "arm64-v8a")
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        enable_language(ASM)
        set(CRYPTOLIB_ASM_AARCH64 TRUE)
        list(APPEND CRYPTOLIB_ASM_SOURCES
            "${CMAKE_CURRENT_SOURCE_DIR}/src/bignum/mont_arm64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sha256_arm64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sha512_arm64.S"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/aes_cbc_arm64.S")
        if(CRYPTOLIB_FE256_P256_MONT_ASM)
            list(APPEND CRYPTOLIB_ASM_SOURCES
                "${CMAKE_CURRENT_SOURCE_DIR}/src/ecc/fe256_p256_mont_arm64.S"
                "${CMAKE_CURRENT_SOURCE_DIR}/src/ecc/fe256_sm2_mont_arm64.S")
        endif()
        if(CRYPTOLIB_FE256_NISTZ_ASM)
            list(APPEND CRYPTOLIB_ASM_SOURCES
                "${CMAKE_CURRENT_SOURCE_DIR}/src/ecc/ecp_nistz256_arm64.S")
        endif()
        if(CRYPTOLIB_ARMV8_MONT_ASM)
            list(APPEND CRYPTOLIB_ASM_SOURCES
                "${CMAKE_CURRENT_SOURCE_DIR}/src/bignum/armv8_mont_arm64.S")
        endif()
        if(CRYPTOLIB_FE64_ARM_ASM)
            list(APPEND CRYPTOLIB_ASM_SOURCES
                "${CMAKE_CURRENT_SOURCE_DIR}/src/curve25519/x25519_fe64_arm64.S")
        endif()
    endif()
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "构建类型" FORCE)
endif()

file(GLOB_RECURSE CRYPTOLIB_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c")

if(CRYPTOLIB_BUILD_SHARED)
    add_library(cryptolib SHARED ${CRYPTOLIB_SOURCES} ${CRYPTOLIB_ASM_SOURCES})
else()
    add_library(cryptolib STATIC ${CRYPTOLIB_SOURCES} ${CRYPTOLIB_ASM_SOURCES})
endif()

if(CRYPTOLIB_ASM_SOURCES)
    set_source_files_properties(${CRYPTOLIB_ASM_SOURCES} PROPERTIES LANGUAGE ASM)
    target_compile_options(cryptolib PRIVATE
        $<$<COMPILE_LANGUAGE:ASM>:-xassembler-with-cpp>)
endif()
if(CRYPTOLIB_ASM_X86)
    # RSA CIOS（mont_adx.c）在 BMI2 下可吐 MULX；运行时仍按 CPU 特征走 256 ASM
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/bignum/mont_adx.c"
        PROPERTIES COMPILE_OPTIONS "-mbmi2;-madx")
    # fe51 模乘/平方走 MULX；fe64 的 121665 乘也走 MULX
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/curve25519/curve25519.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/curve25519/x25519_fe64.c"
        PROPERTIES COMPILE_OPTIONS "-mbmi2;-madx")
    # Clang 不认 #pragma GCC target，改由编译选项给出（运行时仍按 CPU 特征分派）
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        set_source_files_properties(
            "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/sm4_avx2.c"
            PROPERTIES COMPILE_OPTIONS "-mavx2;-mssse3;-maes;-mgfni")
        set_source_files_properties(
            "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/sm4_avx512.c"
            PROPERTIES COMPILE_OPTIONS "-mavx512f;-mavx512bw;-mavx512vl;-mgfni;-mavx2;-mssse3")
    endif()
    # SHA3 Keccak-f[1600]：ANDN / 更好的 64 位轮换调度
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sha3.c"
        PROPERTIES COMPILE_OPTIONS "-mbmi2")
endif()

# aarch64：AES/SHA2/PMULL 内建函数需 +crypto（运行时仍按 HWCAP 分发）
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$" OR ANDROID_ABI STREQUAL "arm64-v8a")
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/aes_arm.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/sm4_neon.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sha256_arm.c"
        PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
    # gcm_hw 不能带 +sha3：编译器会自动合成 EOR3，在无 SHA3 的核上 SIGILL
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/gcm_hw.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/aes_gcm_arm.c"
        PROPERTIES COMPILE_OPTIONS "-march=armv8-a+crypto")
    # EOR3 版内核：仅在 CL_CPU_ARM_SHA3 时调用
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/symmetric/aes_gcm_arm_eor3.c"
        PROPERTIES COMPILE_OPTIONS "-march=armv8.2-a+crypto+sha3")
    # ARMv8.2-SHA512/SHA3 extension intrinsics (sha512h/q, eor3) need +sha3.
    # Runtime-gated by CL_CPU_ARM_SHA512 / CL_CPU_ARM_SHA3.
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sha512_armv8.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/digest/sha3_armv8.c"
        PROPERTIES COMPILE_OPTIONS "-march=armv8.2-a+sha3")
    if(CRYPTOLIB_ARM64_MONT_ASM)
        target_compile_definitions(cryptolib PRIVATE CRYPTOLIB_ARM64_MONT_ASM=1)
    endif()
    if(CRYPTOLIB_FE256_P256_MONT_ASM)
        # 头文件与测试均需看见 asm 路径
        add_compile_definitions(CRYPTOLIB_FE256_P256_MONT_ASM=1)
    endif()
    if(CRYPTOLIB_FE256_NISTZ_ASM)
        add_compile_definitions(CRYPTOLIB_FE256_NISTZ_ASM=1)
    endif()
    if(CRYPTOLIB_ARMV8_MONT_ASM)
        add_compile_definitions(CRYPTOLIB_ARMV8_MONT_ASM=1)
    endif()
    if(CRYPTOLIB_FE64_ARM_ASM)
        target_compile_definitions(cryptolib PRIVATE CRYPTOLIB_FE64_ARM_ASM=1)
    endif()
endif()

add_library(cryptolib::cryptolib ALIAS cryptolib)

target_include_directories(cryptolib
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

set_target_properties(cryptolib PROPERTIES
    OUTPUT_NAME cryptolib
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON)

if(WIN32)
    # BCryptGenRandom 用于密码学安全随机数
    target_link_libraries(cryptolib PUBLIC bcrypt)
endif()

if(MSVC)
    target_compile_options(cryptolib PRIVATE /W4 /guard:cf)
else()
    target_compile_options(cryptolib PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
        -Wmissing-prototypes -Wpointer-arith -Wcast-align
        -fstack-protector-strong)
    if(CRYPTOLIB_SANITIZE)
        target_compile_options(cryptolib PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        # 静态库自身不链接，必须传给使用者
        target_link_options(cryptolib PUBLIC -fsanitize=address,undefined)
    endif()
endif()

if(CRYPTOLIB_CTGRIND)
    target_compile_definitions(cryptolib PUBLIC CRYPTOLIB_CTGRIND=1)
endif()

if(CRYPTOLIB_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(CRYPTOLIB_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS cryptolib
    EXPORT cryptolibTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES include/cryptolib.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT cryptolibTargets
    FILE cryptolibTargets.cmake
    NAMESPACE cryptolib::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cryptolib)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/cryptolibConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/cryptolibConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cryptolib)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/cryptolibConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/cryptolibConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/cryptolibConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cryptolib)
