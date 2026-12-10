file(GLOB TEST_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/test_*.c")

add_executable(cryptolib_tests ${TEST_SOURCES})

target_link_libraries(cryptolib_tests PRIVATE cryptolib)
target_include_directories(cryptolib_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/src)

file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/tmp")

target_compile_definitions(cryptolib_tests PRIVATE
    CRYPTOLIB_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
    CRYPTOLIB_TEST_TMP_DIR="${CMAKE_CURRENT_BINARY_DIR}/tmp")

if(MSVC)
    target_compile_options(cryptolib_tests PRIVATE /W4)
else()
    target_compile_options(cryptolib_tests PRIVATE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes)
endif()

add_test(NAME cryptolib.unit COMMAND cryptolib_tests)
set_tests_properties(cryptolib.unit PROPERTIES TIMEOUT 900)
