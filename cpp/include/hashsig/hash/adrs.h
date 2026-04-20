// hashsig is UNAUDITED research-grade cryptography. Do not use to
// secure real funds or production systems.

#ifndef HASHSIG_HASH_ADRS_H
#define HASHSIG_HASH_ADRS_H

#include <array>
#include <cstdint>

namespace hashsig::hash {

// Address type constants per the SPHINCS+ specification. ADRS::type selects
// which portion of the type-specific fields is meaningful.
inline constexpr uint32_t AddrTypeWOTSHash  = 0;
inline constexpr uint32_t AddrTypeWOTSPK    = 1;
inline constexpr uint32_t AddrTypeTree      = 2;
inline constexpr uint32_t AddrTypeFORSTree  = 3;
inline constexpr uint32_t AddrTypeFORSRoots = 4;
inline constexpr uint32_t AddrTypeWOTSPRF   = 5;
inline constexpr uint32_t AddrTypeFORSPRF   = 6;
inline constexpr uint32_t AddrTypeWOTSCMsg  = 7;

// ADRS is the SPHINCS+ address structure. The full 32-byte internal layout
// is carried for clarity; bytes() exposes the 22-byte compressed form used
// by the SHA-256 tweakable hash family (SPHINCS+ SHA-256 instantiation).
//
// Internal layout (32 bytes):
//   [0..3]   layer      uint32 BE
//   [4..11]  tree       uint64 BE
//   [12..15] type       uint32 BE
//   [16..31] four type-specific uint32 BE slots (three used: f1, f2, f3)
//
// Compressed wire layout (22 bytes):
//   [0]      layer (1 byte — SPHINCS+ caps layers at 255)
//   [1..8]   tree  (8 bytes BE)
//   [9]      type  (1 byte)
//   [10..13] f1    (4 bytes BE)
//   [14..17] f2    (4 bytes BE)
//   [18..21] f3    (4 bytes BE)
class ADRS {
public:
    static constexpr std::size_t kCompressedSize = 22;
    using Compressed = std::array<unsigned char, kCompressedSize>;

    ADRS() = default;

    void set_layer(uint32_t l) { layer_ = l; }
    void set_tree(uint64_t t)  { tree_ = t; }

    // Setting type zeroes the three type-specific fields.
    void set_type(uint32_t t) {
        typ_ = t;
        f1_ = f2_ = f3_ = 0;
    }

    // WOTS-family setters.
    void set_key_pair(uint32_t i) { f1_ = i; }
    void set_chain(uint32_t i)    { f2_ = i; }
    void set_hash(uint32_t i)     { f3_ = i; }

    // XMSS auth-path / tree setters.
    void set_tree_height(uint32_t h) { f2_ = h; }
    void set_tree_index(uint32_t i)  { f3_ = i; }

    // FORS setter.
    void set_fors_tree_index(uint32_t i) { f3_ = i; }

    // Accessor for the last-written key-pair value. Used when a caller passes
    // an ADRS through to a primitive that needs to preserve the WOTS keypair
    // identity.
    uint32_t key_pair() const { return f1_; }

    // 22-byte compressed wire form, matching the Go reference implementation
    // byte-for-byte.
    Compressed bytes() const;

    // Rebuild an ADRS from the 22-byte compressed wire form.
    static ADRS from_bytes(const Compressed& b);

    bool operator==(const ADRS&) const = default;

private:
    uint32_t layer_ = 0;
    uint64_t tree_  = 0;
    uint32_t typ_   = 0;
    uint32_t f1_    = 0;
    uint32_t f2_    = 0;
    uint32_t f3_    = 0;
};

} // namespace hashsig::hash

#endif // HASHSIG_HASH_ADRS_H
