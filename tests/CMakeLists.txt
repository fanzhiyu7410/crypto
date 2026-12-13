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
find_package(OpenSSL)
if(OpenSSL_FOUND)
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
