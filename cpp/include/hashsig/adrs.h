// hashsig/adrs.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// The 22-byte address (BIP "ADRS"):
//
//   height (1) || index (8) || type (1) || word1 (4) || word2 (4) || word3 (4)
//
// On the stateless path height/index are the hypertree layer and the XMSS
// tree address; on the stateful path they are the FXMSS node height and
// index. All integers are big-endian.

#ifndef HASHSIG_ADRS_H
#define HASHSIG_ADRS_H

#include <hashsig/params.h>

#include <array>
#include <cstddef>
#include <cstdint>

namespace hashsig::hash {

inline constexpr std::size_t ADRS_SIZE = 22;

using ADRS = std::array<std::uint8_t, ADRS_SIZE>;

// Pack serializes the common prefix, address type and three payload words.
constexpr ADRS Pack(std::uint8_t height, std::uint64_t index, std::uint8_t type,
                    std::uint32_t w1 = 0, std::uint32_t w2 = 0, std::uint32_t w3 = 0)
{
    ADRS a{};
    a[0] = height;
    for (std::size_t i = 0; i < 8; ++i) a[1 + i] = static_cast<std::uint8_t>(index >> (56 - 8 * i));
    a[9] = type;
    const std::uint32_t words[3] = {w1, w2, w3};
    for (std::size_t w = 0; w < 3; ++w) {
        for (std::size_t i = 0; i < 4; ++i) a[10 + 4 * w + i] = static_cast<std::uint8_t>(words[w] >> (24 - 8 * i));
    }
    return a;
}

// WotsTwHash is the address of one WOTS-TW chain step.
constexpr ADRS WotsTwHash(std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair, std::uint32_t chain,
                          std::uint32_t hash_index)
{
    return Pack(layer, tree, SL_WOTS_TW_HASH, keypair, chain, hash_index);
}

// WotsTwPrf is the address of a WOTS-TW chain secret.
constexpr ADRS WotsTwPrf(std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair, std::uint32_t chain)
{
    return Pack(layer, tree, SL_WOTS_TW_PRF, keypair, chain);
}

// WotsTwPk is the address of a WOTS-TW public-key compression.
constexpr ADRS WotsTwPk(std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair)
{
    return Pack(layer, tree, SL_WOTS_TW_PK, keypair);
}

// XmssTree is the address of an internal node of an SLH-DSA XMSS tree.
constexpr ADRS XmssTree(std::uint8_t layer, std::uint64_t tree, std::uint32_t tree_height, std::uint32_t tree_index)
{
    return Pack(layer, tree, SL_XMSS_TREE, 0, tree_height, tree_index);
}

// ForsTree is the address of a FORS leaf (height 0) or internal node.
constexpr ADRS ForsTree(std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair, std::uint32_t tree_height,
                        std::uint32_t tree_index)
{
    return Pack(layer, tree, SL_FORS_TREE, keypair, tree_height, tree_index);
}

// ForsRoots is the address of the FORS root compression.
constexpr ADRS ForsRoots(std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair)
{
    return Pack(layer, tree, SL_FORS_ROOTS, keypair);
}

// ForsPrf is the address of a FORS leaf secret.
constexpr ADRS ForsPrf(std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair, std::uint32_t tree_index)
{
    return Pack(layer, tree, SL_FORS_PRF, keypair, 0, tree_index);
}

// WotsCHash is the address of one WOTS+C chain step.
constexpr ADRS WotsCHash(std::uint8_t height, std::uint64_t index, std::uint32_t chain, std::uint32_t hash_index)
{
    return Pack(height, index, SF_WOTS_C_HASH, 0, chain, hash_index);
}

// WotsCPrf is the address of a WOTS+C chain secret. The FXMSS tree shape and
// depth are mixed into word1 so that keys of different structures never
// share chain secrets.
constexpr ADRS WotsCPrf(std::uint8_t height, std::uint64_t index, std::uint8_t tree_shape, std::uint8_t tree_depth,
                        std::uint32_t chain)
{
    return Pack(height, index, SF_WOTS_C_PRF,
                (static_cast<std::uint32_t>(tree_shape) << 24) | (static_cast<std::uint32_t>(tree_depth) << 16), chain);
}

// WotsCPk is the address of a WOTS+C public-key compression.
constexpr ADRS WotsCPk(std::uint8_t height, std::uint64_t index) { return Pack(height, index, SF_WOTS_C_PK); }

// WotsCGrind is the address used by H_grind.
constexpr ADRS WotsCGrind(std::uint8_t height, std::uint64_t index) { return Pack(height, index, SF_WOTS_C_GRIND); }

// FxmssTree is the address of an internal FXMSS node.
constexpr ADRS FxmssTree(std::uint8_t height, std::uint64_t index) { return Pack(height, index, SF_FXMSS_TREE); }

} // namespace hashsig::hash

#endif // HASHSIG_ADRS_H
