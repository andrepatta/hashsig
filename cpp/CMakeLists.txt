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
option(HASHSIG_SHA256_HW "Use the x86 SHA-NI or ARMv8 SHA2 instructions for SHA-256 when the CPU has them" ON)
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

# The SHRINCS BIP's own vectors: the fingerprints committed in the
# third_party/shrincs-bip submodule, and the CSV files `make
# official-vectors` generates from it.
set(HASHSIG_BIP_VECTORS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../third_party/shrincs-bip/vectors"
    CACHE PATH "Directory holding the SHRINCS BIP vector fingerprints (*.csv.fp)")
set(HASHSIG_OFFICIAL_VECTORS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../test-vectors/official/vectors"
    CACHE PATH "Directory holding the generated SHRINCS BIP vector CSV files")

# ---------------------------------------------------------------------------
# Vendored Bitcoin Core SHA-256 and HMAC-SHA256. The portable transform is
# always built; the x86 SHA-NI or ARMv8 SHA2 transform is added when the
# compiler supports it and is used only on CPUs that have the instructions.
# ---------------------------------------------------------------------------
add_library(hashsig_crypto STATIC
    third_party/bitcoin_crypto/sha256.cpp
    third_party/bitcoin_crypto/hmac_sha256.cpp
)
target_include_directories(hashsig_crypto PUBLIC third_party/bitcoin_crypto)
target_compile_options(hashsig_crypto PRIVATE -Wall -Wextra)
set_target_properties(hashsig_crypto PROPERTIES POSITION_INDEPENDENT_CODE ON)

set(HASHSIG_SHA256_IMPLEMENTATIONS "standard")
if(HASHSIG_SHA256_HW)
    include(CheckCXXSourceCompiles)
    include(CMakePushCheckState)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|i[3-6]86)$")
        set(HASHSIG_X86_SHANI_FLAGS -msse4.1 -msha)
        cmake_push_check_state(RESET)
        set(CMAKE_REQUIRED_FLAGS "-msse4.1 -msha")
        check_cxx_source_compiles("
            #include <immintrin.h>
            int main() {
                __m128i a = _mm_set1_epi32(1);
                a = _mm_sha256rnds2_epu32(a, a, a);
                a = _mm_blend_epi16(a, _mm_sha256msg1_epu32(a, a), 0xF0);
                return _mm_extract_epi32(_mm_sha256msg2_epu32(a, a), 0);
            }" HASHSIG_HAVE_X86_SHANI)
        cmake_pop_check_state()
        if(HASHSIG_HAVE_X86_SHANI)
            target_sources(hashsig_crypto PRIVATE third_party/bitcoin_crypto/sha256_x86_shani.cpp)
            set_source_files_properties(third_party/bitcoin_crypto/sha256_x86_shani.cpp
                PROPERTIES COMPILE_OPTIONS "${HASHSIG_X86_SHANI_FLAGS}")
            target_compile_definitions(hashsig_crypto PRIVATE HASHSIG_ENABLE_X86_SHANI)
            list(APPEND HASHSIG_SHA256_IMPLEMENTATIONS "x86_shani")
        endif()
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64|armv8.*)$")
        set(HASHSIG_ARM_SHANI_FLAGS -march=armv8-a+crypto)
        cmake_push_check_state(RESET)
        set(CMAKE_REQUIRED_FLAGS "-march=armv8-a+crypto")
        check_cxx_source_compiles("
            #include <arm_acle.h>
            #include <arm_neon.h>
            int main() {
                uint32x4_t a = vdupq_n_u32(1);
                a = vsha256hq_u32(a, a, a);
                a = vsha256h2q_u32(a, a, a);
                a = vsha256su1q_u32(vsha256su0q_u32(a, a), a, a);
                return (int)vgetq_lane_u32(a, 0);
            }" HASHSIG_HAVE_ARM_SHANI)
        cmake_pop_check_state()
        if(HASHSIG_HAVE_ARM_SHANI)
            target_sources(hashsig_crypto PRIVATE third_party/bitcoin_crypto/sha256_arm_shani.cpp)
            set_source_files_properties(third_party/bitcoin_crypto/sha256_arm_shani.cpp
                PROPERTIES COMPILE_OPTIONS "${HASHSIG_ARM_SHANI_FLAGS}")
            target_compile_definitions(hashsig_crypto PRIVATE HASHSIG_ENABLE_ARM_SHANI)
            list(APPEND HASHSIG_SHA256_IMPLEMENTATIONS "arm_shani")
        endif()
    endif()
endif()
message(STATUS "hashsig SHA-256 implementations: ${HASHSIG_SHA256_IMPLEMENTATIONS}")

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
