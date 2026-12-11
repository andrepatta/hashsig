// Copyright (c) 2014-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Trimmed for hashsig: the CSHA256 hasher class, with the portable
// transform and the x86 SHA-NI and ARMv8 SHA2 transforms chosen at run
// time. The SSE4/AVX2 assembly variants and the SHA256D64 fast path are
// removed, and SHA256AutoDetect is replaced by SHA256SelectImplementation,
// which runs automatically on first use.

#ifndef HASHSIG_THIRDPARTY_BITCOIN_CRYPTO_SHA256_H
#define HASHSIG_THIRDPARTY_BITCOIN_CRYPTO_SHA256_H

#include <cstdint>
#include <cstdlib>

namespace hashsig::crypto {

/** A hasher class for SHA-256. */
class CSHA256
{
private:
    uint32_t s[8];
    unsigned char buf[64];
    uint64_t bytes{0};

public:
    static constexpr size_t OUTPUT_SIZE = 32;

    CSHA256();
    CSHA256& Write(const unsigned char* data, size_t len);
    void Finalize(unsigned char hash[OUTPUT_SIZE]);
    CSHA256& Reset();
};

/** Returns the name of the compression function in use: "standard"
 *  (portable), "x86_shani" or "arm_shani". */
const char* SHA256Implementation();

/** Selects the fastest compression function this CPU supports, or the
 *  portable one when allow_hardware is false, and returns its name. A
 *  hardware transform is used only if it matches the portable one on a
 *  self-test. Selection runs automatically on first use; tests call this
 *  to compare implementations. It must not run while another thread
 *  hashes. */
const char* SHA256SelectImplementation(bool allow_hardware = true);

} // namespace hashsig::crypto

#endif // HASHSIG_THIRDPARTY_BITCOIN_CRYPTO_SHA256_H
