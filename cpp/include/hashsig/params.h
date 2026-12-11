// hashsig/params.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// The single SHRINCS parameter set (BIP "Parameters"), its derived
// constants (BIP "Derived Constants"), the FXMSS tree shapes and the ADRS
// type values. Names follow the BIP.

#ifndef HASHSIG_PARAMS_H
#define HASHSIG_PARAMS_H

#include <cstddef>
#include <cstdint>

namespace hashsig {

// ceildiv(a, b): a / b rounded up (BIP "Utilities").
constexpr std::size_t ceildiv(std::size_t a, std::size_t b) { return (a + b - 1) / b; }

// Parameters.
inline constexpr std::size_t WOTS_C_CHAIN_BITS = 4;
inline constexpr std::size_t WOTS_TW_CHAIN_BITS = 4;
inline constexpr std::size_t SPHX_LAYER_COUNT = 5;
inline constexpr std::size_t SPHX_XMSS_HEIGHT = 9;
inline constexpr std::size_t SPHX_FORS_HEIGHT = 13;
inline constexpr std::size_t SPHX_FORS_COUNT = 10;
inline constexpr std::size_t FXMSS_HEIGHT = 255;
inline constexpr std::size_t BXMSS_MAX_DEPTH = 64;
inline constexpr std::size_t FXMSS_INDEX_BITS = 64;

static_assert(BXMSS_MAX_DEPTH <= FXMSS_INDEX_BITS);

// N is the byte length of every tweakable-hash and PRF output.
inline constexpr std::size_t N = 16;

namespace detail {
// 1 + the number of n in [1, WOTS_TW_CHAIN_COUNT1) with
// 2^(WOTS_TW_CHAIN_BITS * n) <= WOTS_TW_CHECKSUM_MAX.
constexpr std::size_t WotsTwChainCount2(std::size_t count1, std::size_t bits, std::size_t checksum_max)
{
    std::size_t c = 1;
    for (std::size_t n = 1; n < count1 && bits * n < 64; ++n) {
        if ((std::uint64_t{1} << (bits * n)) <= checksum_max) ++c;
    }
    return c;
}
} // namespace detail

// Derived constants.
inline constexpr std::size_t WOTS_TW_CHAIN_COUNT1 = ceildiv(128, WOTS_TW_CHAIN_BITS);
inline constexpr std::size_t WOTS_TW_CHECKSUM_MAX = WOTS_TW_CHAIN_COUNT1 * ((std::size_t{1} << WOTS_TW_CHAIN_BITS) - 1);
inline constexpr std::size_t WOTS_TW_CHAIN_COUNT2 =
    detail::WotsTwChainCount2(WOTS_TW_CHAIN_COUNT1, WOTS_TW_CHAIN_BITS, WOTS_TW_CHECKSUM_MAX);
inline constexpr std::size_t WOTS_TW_CHAIN_COUNT = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2;
inline constexpr std::size_t WOTS_TW_CHAINS_SIZE = WOTS_TW_CHAIN_COUNT * N;
inline constexpr std::size_t WOTS_C_CHAIN_COUNT = ceildiv(128, WOTS_C_CHAIN_BITS);
inline constexpr std::size_t WOTS_C_CHAINS_SIZE = WOTS_C_CHAIN_COUNT * N;
inline constexpr std::size_t WOTS_C_CONSTANT_SUM =
    ceildiv((WOTS_C_CHAIN_COUNT - 1) * ((std::size_t{1} << WOTS_C_CHAIN_BITS) - 1) +
                (std::size_t{1} << WOTS_C_CHAIN_BITS) - (std::size_t{1} << (WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128)),
            2);
inline constexpr std::size_t SPHX_XMSS_SIGNATURE_SIZE = WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT;
inline constexpr std::size_t HYPERTREE_SIGNATURE_SIZE = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE;
inline constexpr std::size_t FXMSS_SIGNATURE_SIZE_MIN = 2 + WOTS_C_CHAINS_SIZE + N;
inline constexpr std::size_t FXMSS_SIGNATURE_SIZE_MAX = 2 + WOTS_C_CHAINS_SIZE + N * FXMSS_HEIGHT;
inline constexpr std::size_t SHRINCS_SF_SIGNATURE_SIZE_MIN = 1 + N + 1 + FXMSS_SIGNATURE_SIZE_MIN;
inline constexpr std::size_t SHRINCS_SF_SIGNATURE_SIZE_MAX = 1 + N + 8 + FXMSS_SIGNATURE_SIZE_MAX;
inline constexpr std::size_t FORS_DIGEST_SIZE = ceildiv(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT, 8);
inline constexpr std::size_t FORS_SIGNATURE_SIZE = N * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1);
inline constexpr std::size_t SPHX_TREE_INDEX_BITS = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1);
inline constexpr std::size_t SPHX_DIGEST_TREE_INDEX_SIZE = ceildiv(SPHX_TREE_INDEX_BITS, 8);
inline constexpr std::size_t SPHX_DIGEST_LEAF_INDEX_SIZE = ceildiv(SPHX_XMSS_HEIGHT, 8);
inline constexpr std::size_t SPHX_DIGEST_PREFIX_SIZE =
    FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE;
inline constexpr std::size_t SPHX_SIGNATURE_SIZE = N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE;
inline constexpr std::size_t SHRINCS_SL_SIGNATURE_SIZE = 1 + SPHX_SIGNATURE_SIZE;

// The stateful and stateless signature shapes are told apart by length
// and indicator byte; the largest stateful signature must stay smaller
// than a stateless one.
static_assert(SHRINCS_SF_SIGNATURE_SIZE_MAX < SHRINCS_SL_SIGNATURE_SIZE);
// The H_msg_sl digest must hold the FORS digest and both indexes.
static_assert(SPHX_DIGEST_PREFIX_SIZE <= 32);
static_assert(SPHX_TREE_INDEX_BITS <= 64 && SPHX_DIGEST_TREE_INDEX_SIZE <= 8);
static_assert(SPHX_XMSS_HEIGHT <= 32 && SPHX_DIGEST_LEAF_INDEX_SIZE <= 4);
// The FXMSS height is an 8-bit address field and the stateless indicator.
static_assert(FXMSS_HEIGHT <= 255);

// FXMSS tree shapes (BIP "Tree Shapes").
inline constexpr std::uint8_t FXMSS_SHAPE_UNBALANCED = 0;
inline constexpr std::uint8_t FXMSS_SHAPE_BALANCED = 1;

// ADRS type values (BIP "ADRS Types").
inline constexpr std::uint8_t SL_WOTS_TW_HASH = 0;
inline constexpr std::uint8_t SL_WOTS_TW_PK = 1;
inline constexpr std::uint8_t SL_XMSS_TREE = 2;
inline constexpr std::uint8_t SL_FORS_TREE = 3;
inline constexpr std::uint8_t SL_FORS_ROOTS = 4;
inline constexpr std::uint8_t SL_WOTS_TW_PRF = 5;
inline constexpr std::uint8_t SL_FORS_PRF = 6;
inline constexpr std::uint8_t SF_WOTS_C_HASH = 16;
inline constexpr std::uint8_t SF_WOTS_C_PK = 17;
inline constexpr std::uint8_t SF_FXMSS_TREE = 18;
inline constexpr std::uint8_t SF_WOTS_C_PRF = 21;
inline constexpr std::uint8_t SF_WOTS_C_GRIND = 22;

} // namespace hashsig

#endif // HASHSIG_PARAMS_H
