// hashsig/fxmss.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Flexible XMSS, the stateful component: a tree of WOTS+C leaves with an
// unbalanced (UXMSS) or balanced (BXMSS) shape (BIP "FXMSS").

#ifndef HASHSIG_FXMSS_H
#define HASHSIG_FXMSS_H

#include <hashsig/hash.h>
#include <hashsig/result.h>

#include <cstdint>
#include <optional>

namespace hashsig::fxmss {

// SignatureSize returns the FXMSS signature length for a leaf at
// leaf_height: a WOTS+C signature plus one node per level of depth.
std::size_t SignatureSize(std::uint8_t leaf_height);

// Node is fxmss_node: the node at (node_index, node_height) of the FXMSS
// tree with the given shape and depth. node_height is FXMSS_HEIGHT minus the
// node's depth.
hash::Node Node(const hash::Ctx& c, ByteSpan sk_seed, std::uint64_t node_index, std::uint8_t node_height,
                std::uint8_t tree_shape, std::uint8_t tree_depth);

// Sign is fxmss_sign: a WOTS+C signature by the leaf at (leaf_index,
// leaf_height) followed by its authentication path.
Result<Bytes> Sign(const hash::Ctx& c, ByteSpan digest, ByteSpan sk_seed, std::uint64_t leaf_index,
                   std::uint8_t leaf_height, std::uint8_t tree_shape, std::uint8_t tree_depth);

// PubkeyFromSig is fxmss_pubkey_from_sig. It returns nullopt if the WOTS+C
// counter is invalid. sig.size() must equal SignatureSize(leaf_height).
std::optional<hash::Node> PubkeyFromSig(const hash::Ctx& c, std::uint64_t leaf_index, std::uint8_t leaf_height,
                                        ByteSpan sig, ByteSpan digest);

} // namespace hashsig::fxmss

#endif // HASHSIG_FXMSS_H
