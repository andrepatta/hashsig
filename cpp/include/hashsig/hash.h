// hashsig/hash.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// The SHA-256 tweakable hash functions, PRFs, message PRFs and message
// digests (BIP "Hash and Pseudorandom Functions").

#ifndef HASHSIG_HASH_H
#define HASHSIG_HASH_H

#include <hashsig/adrs.h>
#include <hashsig/params.h>
#include <hashsig/util.h>

#include <sha256.h>

#include <array>
#include <cstdint>
#include <initializer_list>

namespace hashsig::hash {

// Node is a 16-byte tweakable-hash output.
using Node = std::array<std::uint8_t, N>;
// Digest is a 32-byte SHA-256 output.
using Digest = std::array<std::uint8_t, 32>;

// Ctx carries the public seed of one key pair together with the SHA-256
// midstate of pk_seed || zeros(48). Every tweakable hash function and PRF
// begins with that 64-byte block (BIP "Padding"), so the midstate is
// computed when the Ctx is created and copied per call. A Ctx is safe for
// concurrent use.
class Ctx
{
public:
    // pk_seed must be 16 bytes.
    explicit Ctx(ByteSpan pk_seed);

    const std::array<std::uint8_t, N>& pk_seed() const { return pk_seed_; }

    // F hashes one 16-byte input: chain steps and FORS leaves.
    Node F(const ADRS& adrs, ByteSpan m1) const;
    // H combines two 16-byte child nodes into their parent.
    Node H(const ADRS& adrs, ByteSpan left, ByteSpan right) const;
    // TSl compresses WOTS-TW chain tips into a WOTS-TW public key (T_sl).
    Node TSl(const ADRS& adrs, ByteSpan ml) const;
    // TSf compresses WOTS+C chain tips into a WOTS+C public key (T_sf).
    Node TSf(const ADRS& adrs, ByteSpan ml) const;
    // Tk compresses FORS tree roots into a FORS public key (T_k).
    Node Tk(const ADRS& adrs, ByteSpan mk) const;
    // HGrind hashes a WOTS+C digest and grinding counter (H_grind). Only the
    // leading 10 bytes of the address (height, index, type) are hashed.
    Node HGrind(const ADRS& adrs, ByteSpan digest, std::uint16_t counter) const;
    // PRF derives a 16-byte secret from sk_seed under adrs.
    Node PRF(ByteSpan sk_seed, const ADRS& adrs) const;

private:
    Node Tweak(std::initializer_list<ByteSpan> parts) const;

    std::array<std::uint8_t, N> pk_seed_;
    crypto::CSHA256 mid_;
};

// Sha256 is the plain SHA-256 hash of the concatenation of parts.
Digest Sha256(std::initializer_list<ByteSpan> parts);

// HmacSha256 is HMAC-SHA256 with a key of at most 64 bytes over the
// concatenation of parts.
Digest HmacSha256(ByteSpan key, std::initializer_list<ByteSpan> parts);

// HMsgSl is H_msg_sl, the stateless signing digest:
//   sha256(R || pk_seed || sha256(R || pk_seed || sl_root || M) || zeros(4))
Digest HMsgSl(ByteSpan r, ByteSpan pk_seed, ByteSpan sl_root, ByteSpan m);

// HMsgSf is H_msg_sf, the stateful signing digest:
//   sha256(R || pk_seed || sha256(R || pk_seed || sf_root || leaf || M) || leaf)
// where leaf = to_bytes(leaf_height, 1) || to_bytes(leaf_index, 8).
Digest HMsgSf(ByteSpan r, ByteSpan pk_seed, ByteSpan sf_root, std::uint8_t leaf_height, std::uint64_t leaf_index,
              ByteSpan m);

// PRFMsgSl is PRF_msg_sl, the stateless per-message randomizer.
Node PRFMsgSl(ByteSpan sk_prf, ByteSpan opt_rand, ByteSpan m);

// PRFMsgSf is PRF_msg_sf, the stateful per-message randomizer. The HMAC key
// is sk_prf || replicate(0xFF, 48).
Node PRFMsgSf(ByteSpan sk_prf, ByteSpan pk_seed, std::uint8_t leaf_height, std::uint64_t leaf_index, ByteSpan m);

// Compression counting. The BIP states its performance figures in SHA-256
// compressions with the pk_seed midstate cached; the counter reproduces
// that accounting so tests can check the algorithm structure against those
// figures.

// Sha256Implementation returns the SHA-256 compression function in use:
// "standard" (portable), "x86_shani" or "arm_shani". The hardware ones are
// chosen automatically on CPUs that have the instructions; every
// implementation computes the same function.
const char* Sha256Implementation();

// FaultInjector is called with the address and output of every tweakable
// hash and PRF evaluation, and may alter the output. Tests use it to
// simulate computation faults; it is never set otherwise. It may be called
// from several threads at once.
using FaultInjector = void (*)(ByteSpan adrs, Node& out);

// SetFaultInjector installs f, or removes the injector when f is null.
void SetFaultInjector(FaultInjector f);

// StartCounting resets the compression counter and enables it.
void StartCounting();
// StopCounting disables the compression counter and returns its value.
std::uint64_t StopCounting();

} // namespace hashsig::hash

#endif // HASHSIG_HASH_H
