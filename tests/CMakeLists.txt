file(GLOB TEST_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/test_*.c")

add_executable(cryptolib_tests ${TEST_SOURCES})

target_link_libraries(cryptolib_tests PRIVATE cryptolib)
target_include_directories(cryptolib_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/src)

file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/tmp")

if(ANDROID)
    # 设备侧路径：与 tools/adb_bench.ps1 推送布局一致
    set(_CL_TEST_DATA "/data/local/tmp/cryptolib/data")
    set(_CL_TEST_TMP "/data/local/tmp/cryptolib/tmp")
else()
    set(_CL_TEST_DATA "${CMAKE_CURRENT_SOURCE_DIR}/data")
    set(_CL_TEST_TMP "${CMAKE_CURRENT_BINARY_DIR}/tmp")
endif()

target_compile_definitions(cryptolib_tests PRIVATE
    CRYPTOLIB_TEST_DATA_DIR="${_CL_TEST_DATA}"
    CRYPTOLIB_TEST_TMP_DIR="${_CL_TEST_TMP}")

# AES-GCM 与 OpenSSL EVP 互通（可选）
# 交叉编译（Android）下不链：静态 libcrypto.a 与 cryptolib 有全局符号冲突
# （bn_init/bn_sub/sha512_*_init 等同名，Windows 上 OpenSSL 是 DLL 所以无此问题）；
# 设备侧互通仍走 openssl CLI 用例（跳过项），bench_openssl 单独成二进制。
find_package(OpenSSL)
if(OpenSSL_FOUND AND NOT CMAKE_CROSSCOMPILING)
    target_link_libraries(cryptolib_tests PRIVATE OpenSSL::Crypto)
    target_compile_definitions(cryptolib_tests PRIVATE CRYPTOLIB_HAVE_OPENSSL=1)
endif()

if(MSVC)
    target_compile_options(cryptolib_tests PRIVATE /W4)
else()
    target_compile_options(cryptolib_tests PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes)
endif()

add_test(NAME cryptolib.unit COMMAND cryptolib_tests)
set_tests_properties(cryptolib.unit PROPERTIES TIMEOUT 900)

if(CRYPTOLIB_CTGRIND)
    find_program(VALGRIND valgrind)
    foreach(_ct ctgrind_ecc ctgrind_rsa)
        add_executable(${_ct} ${_ct}.c)
        target_link_libraries(${_ct} PRIVATE cryptolib)
        target_include_directories(${_ct} PRIVATE ${CMAKE_SOURCE_DIR}/src)
        if(VALGRIND)
            add_test(NAME cryptolib.${_ct}
                COMMAND ${VALGRIND} -q --error-exitcode=1 $<TARGET_FILE:${_ct}>)
            set_tests_properties(cryptolib.${_ct} PROPERTIES TIMEOUT 1800)
        endif()
    endforeach()
endif()
