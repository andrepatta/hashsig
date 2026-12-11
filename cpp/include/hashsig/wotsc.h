// hashsig/wotsc.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// WOTS+C, the constant-sum Winternitz one-time signature of the stateful
// path (BIP "WOTS+C").

#ifndef HASHSIG_WOTSC_H
#define HASHSIG_WOTSC_H

#include <hashsig/hash.h>
#include <hashsig/result.h>

#include <array>
#include <cstdint>
#include <optional>

namespace hashsig::wotsc {

// SIGNATURE_SIZE is the byte length of a WOTS+C signature: a 2-byte
// grinding counter followed by the chain values.
inline constexpr std::size_t SIGNATURE_SIZE = 2 + WOTS_C_CHAINS_SIZE;

using Indexes = std::array<std::uint32_t, WOTS_C_CHAIN_COUNT>;

struct Grind {
    std::uint16_t counter;
    Indexes indexes;
};

// ChainIter is wots_c_chain_iter. Requires start <= stop < 2^WOTS_C_CHAIN_BITS.
hash::Node ChainIter(const hash::Ctx& c, hash::Node node, std::uint32_t start, std::uint32_t stop, std::uint8_t height,
                     std::uint64_t index, std::uint32_t chain);

// MapDigest is wots_c_map_digest: the chain indexes for counter, or nullopt
// if they do not sum to WOTS_C_CONSTANT_SUM. digest must be 32 bytes.
std::optional<Indexes> MapDigest(const hash::Ctx& c, ByteSpan digest, std::uint8_t height, std::uint64_t index,
                                 std::uint16_t counter);

// GrindToConstantSum is wots_c_grind_to_constant_sum: the smallest counter
// whose indexes reach the constant sum, or Error::WotsCGrindExhausted.
Result<Grind> GrindToConstantSum(const hash::Ctx& c, ByteSpan digest, std::uint8_t height, std::uint64_t index);

// PubkeyGen is wots_c_pubkey_gen.
hash::Node PubkeyGen(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t height, std::uint64_t index,
                     std::uint8_t tree_shape, std::uint8_t tree_depth);

// Sign is wots_c_sign. It returns a SIGNATURE_SIZE-byte signature.
Result<Bytes> Sign(const hash::Ctx& c, ByteSpan digest, ByteSpan sk_seed, std::uint8_t height, std::uint64_t index,
                   std::uint8_t tree_shape, std::uint8_t tree_depth);

// PubkeyFromSig is wots_c_pubkey_from_sig. It returns nullopt when the
// signature's counter does not reach the constant sum. sig must be
// SIGNATURE_SIZE bytes.
std::optional<hash::Node> PubkeyFromSig(const hash::Ctx& c, ByteSpan sig, ByteSpan digest, std::uint8_t height,
                                        std::uint64_t index);

} // namespace hashsig::wotsc

#endif // HASHSIG_WOTSC_H
