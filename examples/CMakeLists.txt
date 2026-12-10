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
