// hashsig/xmss.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// XMSS trees of the SLH-DSA hypertree (BIP "XMSS (stateless)"; SLH-DSA
// Algorithms 9-11).

#ifndef HASHSIG_XMSS_H
#define HASHSIG_XMSS_H

#include <hashsig/hash.h>

#include <cstdint>
#include <utility>

namespace hashsig::xmss {

// SIGNATURE_SIZE is the byte length of an XMSS signature: a WOTS-TW
// signature followed by the authentication path.
inline constexpr std::size_t SIGNATURE_SIZE = SPHX_XMSS_SIGNATURE_SIZE;

// Node is xmss_node: the node at (node_index, node_height) of the XMSS tree
// at (layer, tree). Requires node_height <= SPHX_XMSS_HEIGHT and
// node_index < 2^(SPHX_XMSS_HEIGHT - node_height).
hash::Node Node(const hash::Ctx& c, ByteSpan sk_seed, std::uint32_t node_index, std::uint32_t node_height,
                std::uint8_t layer, std::uint64_t tree);

// SignWithRoot is xmss_sign, also returning the tree root, which the
// hypertree needs as the message of the next layer.
std::pair<Bytes, hash::Node> SignWithRoot(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint32_t keypair,
                                          std::uint8_t layer, std::uint64_t tree);

// Sign is xmss_sign.
Bytes Sign(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint32_t keypair, std::uint8_t layer,
           std::uint64_t tree);

// PubkeyFromSig is xmss_pubkey_from_sig. sig must be SIGNATURE_SIZE bytes.
hash::Node PubkeyFromSig(const hash::Ctx& c, std::uint32_t keypair, ByteSpan sig, ByteSpan msg, std::uint8_t layer,
                         std::uint64_t tree);

} // namespace hashsig::xmss

#endif // HASHSIG_XMSS_H
