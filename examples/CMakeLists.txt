add_executable(example_digest example_digest.c)
target_link_libraries(example_digest PRIVATE cryptolib)

add_executable(example_sign example_sign.c)
target_link_libraries(example_sign PRIVATE cryptolib)

add_executable(example_cipher example_cipher.c)
target_link_libraries(example_cipher PRIVATE cryptolib)

add_executable(example_agree example_agree.c)
target_link_libraries(example_agree PRIVATE cryptolib)

add_executable(bench_hw bench_hw.c)
target_link_libraries(bench_hw PRIVATE cryptolib)
target_include_directories(bench_hw PRIVATE ${CMAKE_SOURCE_DIR}/src)

add_executable(bench_gcm_quick bench_gcm_quick.c)
target_link_libraries(bench_gcm_quick PRIVATE cryptolib)
target_include_directories(bench_gcm_quick PRIVATE ${CMAKE_SOURCE_DIR}/src)

add_executable(mont1024_diff mont1024_diff.c)
add_executable(rsa_ifma_smoke rsa_ifma_smoke.c)
target_link_libraries(rsa_ifma_smoke PRIVATE cryptolib)
target_include_directories(rsa_ifma_smoke PRIVATE ${CMAKE_SOURCE_DIR}/src)
target_link_libraries(mont1024_diff PRIVATE cryptolib)
target_include_directories(mont1024_diff PRIVATE ${CMAKE_SOURCE_DIR}/src)

# 与 bench_hw 同口径：bulk×min_sec + 非对称 ops（可选，需系统 OpenSSL）
find_package(OpenSSL)
if(OpenSSL_FOUND)
    add_executable(bench_openssl bench_openssl.c)
    target_link_libraries(bench_openssl PRIVATE OpenSSL::Crypto)
endif()
