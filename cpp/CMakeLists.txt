# hashsig C++ port.
#
# UNAUDITED research-grade cryptography. Do not use to secure real funds
# or production systems.

cmake_minimum_required(VERSION 3.20)

project(hashsig
    VERSION 0.0.0
    DESCRIPTION "UNAUDITED hash-based post-quantum signatures"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

enable_testing()

# Absolute path to the repo-root test-vectors/ directory, so test binaries
# can locate KATs regardless of where they're invoked from.
set(HASHSIG_TEST_VECTORS_DIR "${CMAKE_SOURCE_DIR}/../test-vectors"
    CACHE PATH "Directory holding the cross-language KAT JSON files")

# ---------------------------------------------------------------------------
# Vendored Bitcoin Core portable SHA/HMAC transforms.
# ---------------------------------------------------------------------------
add_library(hashsig_crypto STATIC
    third_party/bitcoin_crypto/sha256.cpp
    third_party/bitcoin_crypto/sha512.cpp
    third_party/bitcoin_crypto/hmac_sha256.cpp
    third_party/bitcoin_crypto/hmac_sha512.cpp
)
target_include_directories(hashsig_crypto PUBLIC
    third_party/bitcoin_crypto
)
target_compile_options(hashsig_crypto PRIVATE -Wall -Wextra)

# ---------------------------------------------------------------------------
# Vendored UniValue — JSON parser used by the test-vector harness only.
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# Tests.
# ---------------------------------------------------------------------------
add_subdirectory(tests)
