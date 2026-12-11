// hashsig/shrincs.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// SHRINCS key generation, signing and verification (BIP "SHRINCS").
//
// These functions are the BIP's algorithms and perform no state
// management. Stateful signing through Sign requires the caller to follow
// the BIP's "On Managing State"; StatefulKey (hashsig/key.h) does so.

#ifndef HASHSIG_SHRINCS_H
#define HASHSIG_SHRINCS_H

#include <hashsig/params.h>
#include <hashsig/result.h>
#include <hashsig/util.h>

#include <array>
#include <cstdint>
#include <optional>

namespace hashsig::shrincs {

// SEED_SIZE is the key-generation seed length: sk_seed || sk_prf || pk_seed.
inline constexpr std::size_t SEED_SIZE = 48;
// SECRET_KEY_SIZE is the serialized secret key length:
// sk_seed || sk_prf || pk_seed || sl_root || sf_structure || sf_root.
inline constexpr std::size_t SECRET_KEY_SIZE = 82;
// PUBLIC_KEY_SIZE is the public key length: pk_seed || sl_root || sf_root.
inline constexpr std::size_t PUBLIC_KEY_SIZE = 48;
// OPT_RAND_SIZE is the length of the optional stateless signing randomness.
inline constexpr std::size_t OPT_RAND_SIZE = 16;
// MAX_CONTEXT_LEN is the longest accepted context.
inline constexpr std::size_t MAX_CONTEXT_LEN = 255;

using Seed = std::array<std::uint8_t, SEED_SIZE>;
using SecretKey = std::array<std::uint8_t, SECRET_KEY_SIZE>;
using PublicKey = std::array<std::uint8_t, PUBLIC_KEY_SIZE>;
using OptRand = std::array<std::uint8_t, OPT_RAND_SIZE>;

// Structure is sf_structure: the FXMSS tree shape byte followed by the
// depth byte.
//
// The structure must come from a trusted source or be validated: building a
// balanced tree of depth d takes 2^d WOTS+C key generations.
struct Structure {
    std::uint8_t shape;
    std::uint8_t depth;

    // Unbalanced returns the UXMSS structure of the given depth. It has
    // depth+1 stateful signing slots.
    static constexpr Structure Unbalanced(std::uint8_t depth) { return {FXMSS_SHAPE_UNBALANCED, depth}; }
    // Balanced returns the BXMSS structure of the given depth. It has 2^depth
    // stateful signing slots.
    static constexpr Structure Balanced(std::uint8_t depth) { return {FXMSS_SHAPE_BALANCED, depth}; }

    // Bytes returns the 2-byte encoding.
    constexpr std::array<std::uint8_t, 2> Bytes() const { return {shape, depth}; }

    // Validate reports Error::InvalidFxmssStructure for an unknown shape, a
    // depth of zero, or a balanced depth above BXMSS_MAX_DEPTH.
    Status Validate() const;

    friend constexpr bool operator==(const Structure&, const Structure&) = default;
};

struct KeyPair {
    SecretKey sk;
    PublicKey pk;
};

// LeafPosition is the (index, height) of a WOTS+C leaf in the FXMSS tree.
struct LeafPosition {
    std::uint64_t index;
    std::uint8_t height;

    friend constexpr bool operator==(const LeafPosition&, const LeafPosition&) = default;
};

// Keygen is shrincs_keygen. seed must be SEED_SIZE bytes sampled from a
// CSPRNG.
Result<KeyPair> Keygen(ByteSpan seed, Structure st);

// PubkeyFromSeckey is shrincs_pubkey_from_seckey.
PublicKey PubkeyFromSeckey(const SecretKey& sk);

// ValidateSecretKey checks that sk equals the output of Keygen for the seed
// and structure it contains. The BIP requires this check for every imported
// secret key. It costs a full key generation.
Status ValidateSecretKey(ByteSpan sk);

// SfLeafSelect is shrincs_sf_leaf_select: the WOTS+C leaf that state_ctr
// selects, or nullopt when state_ctr is absent or beyond the tree's leaves.
// st must be valid.
std::optional<LeafPosition> SfLeafSelect(Structure st, std::optional<std::uint64_t> state_ctr);

// Sign is shrincs_sign. It signs statefully with the leaf state_ctr selects
// and statelessly when state_ctr is absent or selects no leaf. opt_rand is
// absent for deterministic stateless signing or 16 bytes of fresh
// randomness; the stateful path ignores it.
//
// Sign applies fault countermeasures (BIP "Computation Faults"): on the
// stateless path those of slhdsa::Sign; on the stateful path it verifies
// the signature against the public key in sk before returning it. A
// detected fault returns Error::FaultDetected and no signature; on the
// stateful path the state counter it was given counts as used. Without
// faults the output is exactly shrincs_sign's.
//
// sk must be the output of Keygen; check imported keys with
// ValidateSecretKey. Signing two different (msg, ctx) pairs with the same
// state_ctr breaks the scheme: the caller must persist the next counter (or
// a record of exhaustion) before calling Sign. StatefulKey does this.
Result<Bytes> Sign(ByteSpan msg, ByteSpan ctx, ByteSpan sk, std::optional<std::uint64_t> state_ctr,
                   const std::optional<OptRand>& opt_rand);

// Verify is shrincs_verify.
bool Verify(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pk);

} // namespace hashsig::shrincs

#endif // HASHSIG_SHRINCS_H
