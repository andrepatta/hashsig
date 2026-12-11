// hashsig/slhdsa.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// SLH-DSA with the SHRINCS parameter set, the stateless component
// (BIP "Hypertree Signing" and "SLH-DSA"; SLH-DSA Algorithms 12, 13, 22, 24).

#ifndef HASHSIG_SLHDSA_H
#define HASHSIG_SLHDSA_H

#include <hashsig/hash.h>
#include <hashsig/result.h>

#include <array>
#include <cstdint>
#include <optional>

namespace hashsig::slhdsa {

// SIGNATURE_SIZE is SPHX_SIGNATURE_SIZE: R || FORS signature || hypertree signature.
inline constexpr std::size_t SIGNATURE_SIZE = SPHX_SIGNATURE_SIZE;
// MAX_CONTEXT_LEN is the longest context SLH-DSA accepts.
inline constexpr std::size_t MAX_CONTEXT_LEN = 255;

using OptRand = std::array<std::uint8_t, N>;

struct MessageDigest {
    std::array<std::uint8_t, FORS_DIGEST_SIZE> fors_digest;
    std::uint64_t tree_index;
    std::uint32_t leaf_index;
};

// Root computes sl_root, the root of the top-layer XMSS tree.
hash::Node Root(const hash::Ctx& c, ByteSpan sk_seed);

// DigestMessage is slh_dsa_digest_message: the FORS digest, the
// bottom-layer XMSS tree index and the FORS keypair index derived from
// H_msg_sl.
MessageDigest DigestMessage(ByteSpan r, ByteSpan pk_seed, ByteSpan sl_root, ByteSpan msg);

// HypertreeSign is hypertree_sign, with the fault countermeasure of BIP
// "Computation Faults". Each XMSS root below the top layer is the message a
// WOTS-TW key of the next layer signs; a faulty root would make that
// one-time key sign a second value. HypertreeSign therefore builds every
// such tree twice, independently, and compares the roots, and compares the
// top-layer root with sl_root, the cached root from the secret key. It
// returns Error::FaultDetected on any mismatch.
Result<Bytes> HypertreeSign(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint64_t tree_index,
                            std::uint32_t leaf_index, ByteSpan sl_root);

// HypertreeVerify is hypertree_verify.
bool HypertreeVerify(const hash::Ctx& c, ByteSpan msg, ByteSpan sig, std::uint64_t tree_index,
                     std::uint32_t leaf_index, ByteSpan sl_root);

// Sign is slh_dsa_sign. A missing opt_rand selects the deterministic
// variant (pk_seed in its place). The seeds and root must be 16 bytes.
//
// Sign applies the fault countermeasures of BIP "Computation Faults": the
// FORS public key, which the bottom-layer WOTS-TW key signs, is computed
// both from the FORS signature and from the secret key; every hypertree
// root is checked as described at HypertreeSign; and the finished
// signature is verified. Any mismatch returns Error::FaultDetected and no
// signature. Without faults the output is exactly slh_dsa_sign's.
Result<Bytes> Sign(ByteSpan msg, ByteSpan ctx, ByteSpan sk_seed, ByteSpan sk_prf, ByteSpan pk_seed, ByteSpan sl_root,
                   const std::optional<OptRand>& opt_rand);

// Verify is slh_dsa_verify.
bool Verify(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pk_seed, ByteSpan sl_root);

} // namespace hashsig::slhdsa

#endif // HASHSIG_SLHDSA_H
