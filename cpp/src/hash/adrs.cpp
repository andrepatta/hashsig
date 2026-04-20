#include "hashsig/hash/adrs.h"

namespace hashsig::hash {

namespace {

inline void put_u32_be(unsigned char* out, uint32_t x) {
    out[0] = static_cast<unsigned char>(x >> 24);
    out[1] = static_cast<unsigned char>(x >> 16);
    out[2] = static_cast<unsigned char>(x >> 8);
    out[3] = static_cast<unsigned char>(x);
}

inline void put_u64_be(unsigned char* out, uint64_t x) {
    out[0] = static_cast<unsigned char>(x >> 56);
    out[1] = static_cast<unsigned char>(x >> 48);
    out[2] = static_cast<unsigned char>(x >> 40);
    out[3] = static_cast<unsigned char>(x >> 32);
    out[4] = static_cast<unsigned char>(x >> 24);
    out[5] = static_cast<unsigned char>(x >> 16);
    out[6] = static_cast<unsigned char>(x >> 8);
    out[7] = static_cast<unsigned char>(x);
}

inline uint32_t read_u32_be(const unsigned char* in) {
    return (static_cast<uint32_t>(in[0]) << 24) |
           (static_cast<uint32_t>(in[1]) << 16) |
           (static_cast<uint32_t>(in[2]) << 8)  |
            static_cast<uint32_t>(in[3]);
}

inline uint64_t read_u64_be(const unsigned char* in) {
    return (static_cast<uint64_t>(in[0]) << 56) |
           (static_cast<uint64_t>(in[1]) << 48) |
           (static_cast<uint64_t>(in[2]) << 40) |
           (static_cast<uint64_t>(in[3]) << 32) |
           (static_cast<uint64_t>(in[4]) << 24) |
           (static_cast<uint64_t>(in[5]) << 16) |
           (static_cast<uint64_t>(in[6]) << 8)  |
            static_cast<uint64_t>(in[7]);
}

} // namespace

ADRS::Compressed ADRS::bytes() const {
    Compressed b{};
    b[0] = static_cast<unsigned char>(layer_);
    put_u64_be(&b[1], tree_);
    b[9] = static_cast<unsigned char>(typ_);
    put_u32_be(&b[10], f1_);
    put_u32_be(&b[14], f2_);
    put_u32_be(&b[18], f3_);
    return b;
}

ADRS ADRS::from_bytes(const Compressed& b) {
    ADRS a;
    a.layer_ = static_cast<uint32_t>(b[0]);
    a.tree_  = read_u64_be(&b[1]);
    a.typ_   = static_cast<uint32_t>(b[9]);
    a.f1_    = read_u32_be(&b[10]);
    a.f2_    = read_u32_be(&b[14]);
    a.f3_    = read_u32_be(&b[18]);
    return a;
}

} // namespace hashsig::hash
