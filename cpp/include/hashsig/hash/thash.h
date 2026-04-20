// hashsig is UNAUDITED research-grade cryptography. Do not use to
// secure real funds or production systems.

#ifndef HASHSIG_HASH_THASH_H
#define HASHSIG_HASH_THASH_H

#include "hashsig/hash/adrs.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace hashsig::hash {

// SHA-512 raw digest size, used by Hmsg prior to subset extraction.
inline constexpr std::size_t kHmsgDigestSize = 64;

// Params holds the public parameters needed by the tweakable hash family.
// For the L1 instantiation: n = 16.
struct Params {
    std::size_t n = 16;
    std::vector<unsigned char> pk_seed; // length n
};

// F is the single-input tweakable hash (SPHINCS+ SHA-256 "simple" variant).
//
//   F(P, ADRS, M1) = SHA256(P || ADRS_c || M1)[:n]
std::vector<unsigned char>
f(const Params& p, const ADRS& adrs, std::span<const unsigned char> m1);

// H is the two-input tweakable hash, used to compress two n-byte children
// into a Merkle node.
//
//   H(P, ADRS, M1 || M2) = SHA256(P || ADRS_c || M1 || M2)[:n]
std::vector<unsigned char>
h(const Params& p,
  const ADRS& adrs,
  std::span<const unsigned char> m1,
  std::span<const unsigned char> m2);

// Tl is the ℓ-input tweakable hash, used to compress ell chain tops of a
// WOTS+ public key down to a single n-byte commitment.
//
//   T_l(P, ADRS, M1 || ... || Mℓ) = SHA256(P || ADRS_c || concat(Mi))[:n]
std::vector<unsigned char>
tl(const Params& p,
   const ADRS& adrs,
   std::span<const std::span<const unsigned char>> inputs);

// PRF derives a secret-key element from SK.seed and an address.
//
//   PRF(P, SK.seed, ADRS) = SHA256(P || ADRS_c || SK.seed)[:n]
std::vector<unsigned char>
prf(const Params& p,
    std::span<const unsigned char> sk_seed,
    const ADRS& adrs);

// PRFmsg derives the per-signature randomness R used to salt message hashing.
//
//   PRFmsg(SK.prf, opt, M) = SHA256(SK.prf || opt || M)[:n]
std::vector<unsigned char>
prfmsg(const Params& p,
       std::span<const unsigned char> sk_prf,
       std::span<const unsigned char> opt,
       std::span<const unsigned char> msg);

// PRFmsgR derives the SPHINCS+ per-signature randomness R. The paper fixes R
// at 2n bytes regardless of hash output size; counter is serialized as an
// 8-byte big-endian suffix so the signer can re-sample R to try a different
// outer grind attempt.
//
//   R = SHA256(SK.prf || opt || msg || counter_BE8)[:2n]
std::vector<unsigned char>
prfmsg_r(const Params& p,
         std::span<const unsigned char> sk_prf,
         std::span<const unsigned char> opt,
         std::span<const unsigned char> msg,
         uint64_t counter);

// Hmsg binds the message to R and the wallet's public key; returns the raw
// 64-byte SHA-512 digest for the caller to slice.
//
//   Hmsg(R, PK.seed, PK.root, M) = SHA512(R || PK.seed || PK.root || M)
std::vector<unsigned char>
hmsg(std::span<const unsigned char> r,
     std::span<const unsigned char> pk_seed,
     std::span<const unsigned char> pk_root,
     std::span<const unsigned char> msg);

// to_byte_be converts an integer to a big-endian byte vector of the given
// length, matching the SPHINCS+ spec's toByte helper.
std::vector<unsigned char> to_byte_be(uint64_t x, std::size_t length);

} // namespace hashsig::hash

#endif // HASHSIG_HASH_THASH_H
