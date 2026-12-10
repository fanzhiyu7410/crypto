add_executable(example_digest example_digest.c)
target_link_libraries(example_digest PRIVATE cryptolib)

add_executable(example_sign example_sign.c)
target_link_libraries(example_sign PRIVATE cryptolib)
