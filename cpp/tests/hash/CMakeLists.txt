add_executable(vectors_hash vectors_hash.cpp)
target_link_libraries(vectors_hash
    PRIVATE
        hashsig_hash
        hashsig_univalue
)
target_compile_definitions(vectors_hash PRIVATE
    HASHSIG_TEST_VECTORS_DIR="${HASHSIG_TEST_VECTORS_DIR}"
)
target_compile_options(vectors_hash PRIVATE -Wall -Wextra)

add_test(NAME vectors_hash COMMAND vectors_hash)
