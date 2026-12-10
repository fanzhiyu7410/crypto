add_executable(example_digest example_digest.c)
target_link_libraries(example_digest PRIVATE cryptolib)

add_executable(example_sign example_sign.c)
target_link_libraries(example_sign PRIVATE cryptolib)

add_executable(example_cipher example_cipher.c)
target_link_libraries(example_cipher PRIVATE cryptolib)

add_executable(example_agree example_agree.c)
target_link_libraries(example_agree PRIVATE cryptolib)
