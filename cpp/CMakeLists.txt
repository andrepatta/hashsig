# hashsig C++ implementation of SHRINCS.
#
# UNAUDITED research-grade cryptography. Do not use to secure real funds
# or production systems.

cmake_minimum_required(VERSION 3.20)

project(hashsig
    VERSION 0.0.0
    DESCRIPTION "UNAUDITED hash-based post-quantum signatures (SHRINCS)"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(HASHSIG_THREADS "Generate independent tree leaves on multiple threads" ON)
option(HASHSIG_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(HASHSIG_BUILD_TESTS "Build the test-vector and unit tests" ON)
option(HASHSIG_BUILD_BENCH "Build the benchmark program" ON)

set(HASHSIG_WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion)

if(HASHSIG_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
endif()

# Absolute path to the repo-root test-vectors/ directory, so test binaries
# can locate the vectors regardless of where they are invoked from.
set(HASHSIG_TEST_VECTORS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../test-vectors"
    CACHE PATH "Directory holding the cross-language test-vector JSON files")

# ---------------------------------------------------------------------------
# Vendored Bitcoin Core portable SHA-256 and HMAC-SHA256.
# ---------------------------------------------------------------------------
add_library(hashsig_crypto STATIC
    third_party/bitcoin_crypto/sha256.cpp
    third_party/bitcoin_crypto/hmac_sha256.cpp
)
target_include_directories(hashsig_crypto PUBLIC third_party/bitcoin_crypto)
target_compile_options(hashsig_crypto PRIVATE -Wall -Wextra)
set_target_properties(hashsig_crypto PROPERTIES POSITION_INDEPENDENT_CODE ON)

# ---------------------------------------------------------------------------
# hashsig.
# ---------------------------------------------------------------------------
add_library(hashsig STATIC
    src/advisorylock.cpp
    src/filestate.cpp
    src/fors.cpp
    src/fxmss.cpp
    src/hash.cpp
    src/key.cpp
    src/shrincs.cpp
    src/slhdsa.cpp
    src/state.cpp
    src/util.cpp
    src/wotsc.cpp
    src/wotstw.cpp
    src/xmss.cpp
)
target_include_directories(hashsig PUBLIC include)
target_link_libraries(hashsig PUBLIC hashsig_crypto)
target_compile_options(hashsig PRIVATE ${HASHSIG_WARNINGS})
set_target_properties(hashsig PROPERTIES POSITION_INDEPENDENT_CODE ON)
if(HASHSIG_THREADS)
    find_package(Threads REQUIRED)
    target_link_libraries(hashsig PRIVATE Threads::Threads)
else()
    target_compile_definitions(hashsig PRIVATE HASHSIG_NO_THREADS)
endif()

if(HASHSIG_BUILD_TESTS)
    enable_testing()

    # Vendored UniValue: JSON parser used by the test-vector harness only.
    add_library(hashsig_univalue STATIC
        third_party/univalue/lib/univalue.cpp
        third_party/univalue/lib/univalue_get.cpp
        third_party/univalue/lib/univalue_read.cpp
        third_party/univalue/lib/univalue_write.cpp
    )
    target_include_directories(hashsig_univalue
        PUBLIC third_party/univalue/include
        PRIVATE third_party/univalue/lib
    )

    add_subdirectory(tests)
endif()

if(HASHSIG_BUILD_BENCH)
    add_executable(hashsig_bench bench/bench.cpp)
    target_link_libraries(hashsig_bench PRIVATE hashsig)
    target_compile_options(hashsig_bench PRIVATE ${HASHSIG_WARNINGS})
endif()
