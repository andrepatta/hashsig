# Test-vector conformance and unit tests. The vector tests read
# test-vectors/<primitive>.json and check every case byte for byte;
# official_test reads the SHRINCS BIP's own vectors from
# test-vectors/official/.

add_library(hashsig_test_main STATIC test.cpp)
target_link_libraries(hashsig_test_main PUBLIC hashsig hashsig_univalue)
target_compile_definitions(hashsig_test_main PRIVATE
    HASHSIG_TEST_VECTORS_DIR="${HASHSIG_TEST_VECTORS_DIR}"
    HASHSIG_BIP_VECTORS_DIR="${HASHSIG_BIP_VECTORS_DIR}"
    HASHSIG_OFFICIAL_VECTORS_DIR="${HASHSIG_OFFICIAL_VECTORS_DIR}")

find_package(Threads REQUIRED)

foreach(name hash_test wots_test tree_test shrincs_test key_test state_test fault_test sha256_test official_test robustness_test)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE hashsig_test_main Threads::Threads)
    target_compile_options(${name} PRIVATE -Wall -Wextra)
    add_test(NAME ${name} COMMAND ${name})
endforeach()
