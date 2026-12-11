// hashsig/fors.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// FORS, the few-time signature at the bottom of the SLH-DSA hypertree
// (BIP "FORS"; SLH-DSA Algorithms 14-17).

#ifndef HASHSIG_FORS_H
#define HASHSIG_FORS_H

#include <hashsig/hash.h>

#include <cstdint>

namespace hashsig::fors {

// DIGEST_SIZE is the byte length of a FORS message digest.
inline constexpr std::size_t DIGEST_SIZE = FORS_DIGEST_SIZE;
// SIGNATURE_SIZE is the byte length of a FORS signature.
inline constexpr std::size_t SIGNATURE_SIZE = FORS_SIGNATURE_SIZE;

// SkGen is fors_sk_gen. node_index is forest-wide: leaf l of tree t has
// index t*2^SPHX_FORS_HEIGHT + l.
hash::Node SkGen(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair,
                 std::uint32_t node_index);

// Node is fors_node. Requires node_height <= SPHX_FORS_HEIGHT and
// node_index < SPHX_FORS_COUNT * 2^(SPHX_FORS_HEIGHT - node_height).
hash::Node Node(const hash::Ctx& c, ByteSpan sk_seed, std::uint32_t node_index, std::uint32_t node_height,
                std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair);

// Sign is fors_sign. digest must be DIGEST_SIZE bytes.
Bytes Sign(const hash::Ctx& c, ByteSpan digest, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
           std::uint32_t keypair);

// Pubkey computes the FORS public key of the keypair from sk_seed, by
// building all SPHX_FORS_COUNT trees. It equals PubkeyFromSig of every
// valid signature by the keypair; slhdsa::Sign compares the two as a fault
// countermeasure.
hash::Node Pubkey(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
                  std::uint32_t keypair);

// PubkeyFromSig is fors_pubkey_from_sig. sig must be SIGNATURE_SIZE bytes.
hash::Node PubkeyFromSig(const hash::Ctx& c, ByteSpan sig, ByteSpan digest, std::uint8_t layer, std::uint64_t tree,
                         std::uint32_t keypair);

} // namespace hashsig::fors

#endif // HASHSIG_FORS_H
