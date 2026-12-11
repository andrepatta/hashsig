// hashsig/wotstw.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// WOTS-TW, the checksummed Winternitz one-time signature of the stateless
// path (BIP "WOTS-TW"; SLH-DSA Algorithms 5-8).

#ifndef HASHSIG_WOTSTW_H
#define HASHSIG_WOTSTW_H

#include <hashsig/hash.h>

#include <array>
#include <cstdint>

namespace hashsig::wotstw {

// SIGNATURE_SIZE is the byte length of a WOTS-TW signature.
inline constexpr std::size_t SIGNATURE_SIZE = WOTS_TW_CHAINS_SIZE;

using Indexes = std::array<std::uint32_t, WOTS_TW_CHAIN_COUNT>;

// ChainIter is wots_tw_chain_iter: it advances node from chain position
// start to stop. Requires start <= stop < 2^WOTS_TW_CHAIN_BITS.
hash::Node ChainIter(const hash::Ctx& c, hash::Node node, std::uint32_t start, std::uint32_t stop, std::uint8_t layer,
                     std::uint64_t tree, std::uint32_t keypair, std::uint32_t chain);

// MessageToIndexes is wots_tw_message_to_indexes: it maps a 16-byte message
// to WOTS_TW_CHAIN_COUNT chain indexes, the message digits followed by the
// checksum digits (most significant first).
Indexes MessageToIndexes(ByteSpan msg);

// PubkeyGen is wots_tw_pubkey_gen.
hash::Node PubkeyGen(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
                     std::uint32_t keypair);

// Sign is wots_tw_sign. It returns a SIGNATURE_SIZE-byte signature.
Bytes Sign(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
           std::uint32_t keypair);

// PubkeyFromSig is wots_tw_pubkey_from_sig. sig must be SIGNATURE_SIZE bytes.
hash::Node PubkeyFromSig(const hash::Ctx& c, ByteSpan sig, ByteSpan msg, std::uint8_t layer, std::uint64_t tree,
                         std::uint32_t keypair);

} // namespace hashsig::wotstw

#endif // HASHSIG_WOTSTW_H
