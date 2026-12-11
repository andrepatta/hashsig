// Copyright (c) 2014-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Trimmed for hashsig: byte-by-byte ReadBE/WriteBE implementations,
// no dependency on Bitcoin Core's compat/endian.h. Correct on all
// byte orders.

#ifndef HASHSIG_THIRDPARTY_BITCOIN_CRYPTO_COMMON_H
#define HASHSIG_THIRDPARTY_BITCOIN_CRYPTO_COMMON_H

#include <cstdint>

namespace hashsig::crypto {

inline uint16_t ReadBE16(const unsigned char* ptr)
{
    return (static_cast<uint16_t>(ptr[0]) << 8) | static_cast<uint16_t>(ptr[1]);
}

inline uint32_t ReadBE32(const unsigned char* ptr)
{
    return (static_cast<uint32_t>(ptr[0]) << 24) |
           (static_cast<uint32_t>(ptr[1]) << 16) |
           (static_cast<uint32_t>(ptr[2]) << 8)  |
            static_cast<uint32_t>(ptr[3]);
}

inline uint64_t ReadBE64(const unsigned char* ptr)
{
    return (static_cast<uint64_t>(ptr[0]) << 56) |
           (static_cast<uint64_t>(ptr[1]) << 48) |
           (static_cast<uint64_t>(ptr[2]) << 40) |
           (static_cast<uint64_t>(ptr[3]) << 32) |
           (static_cast<uint64_t>(ptr[4]) << 24) |
           (static_cast<uint64_t>(ptr[5]) << 16) |
           (static_cast<uint64_t>(ptr[6]) << 8)  |
            static_cast<uint64_t>(ptr[7]);
}

inline void WriteBE32(unsigned char* ptr, uint32_t x)
{
    ptr[0] = static_cast<unsigned char>(x >> 24);
    ptr[1] = static_cast<unsigned char>(x >> 16);
    ptr[2] = static_cast<unsigned char>(x >> 8);
    ptr[3] = static_cast<unsigned char>(x);
}

inline void WriteBE64(unsigned char* ptr, uint64_t x)
{
    ptr[0] = static_cast<unsigned char>(x >> 56);
    ptr[1] = static_cast<unsigned char>(x >> 48);
    ptr[2] = static_cast<unsigned char>(x >> 40);
    ptr[3] = static_cast<unsigned char>(x >> 32);
    ptr[4] = static_cast<unsigned char>(x >> 24);
    ptr[5] = static_cast<unsigned char>(x >> 16);
    ptr[6] = static_cast<unsigned char>(x >> 8);
    ptr[7] = static_cast<unsigned char>(x);
}

} // namespace hashsig::crypto

#endif // HASHSIG_THIRDPARTY_BITCOIN_CRYPTO_COMMON_H
