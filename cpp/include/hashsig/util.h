// hashsig/util.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Byte types, base_2b (BIP "Utilities"), constant-time comparison,
// secure erasure and the leaf-parallel work helper.

#ifndef HASHSIG_UTIL_H
#define HASHSIG_UTIL_H

#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <span>
#include <vector>

namespace hashsig {

using Bytes = std::vector<std::uint8_t>;
using ByteSpan = std::span<const std::uint8_t>;

// Base2b is base_2b: it splits the leading out_len*b bits of x into out_len
// big-endian groups of b bits each. Bits beyond the end of x read as zero.
// Requires 0 < b <= 64 and out_len > 0.
std::vector<std::uint64_t> Base2b(ByteSpan x, unsigned b, std::size_t out_len);

// ConstantTimeEqual reports whether a and b are equal, in time that depends
// only on their lengths.
bool ConstantTimeEqual(ByteSpan a, ByteSpan b);

// MemoryCleanse overwrites len bytes at p with zeros in a way the compiler
// does not remove.
void MemoryCleanse(void* p, std::size_t len);

// ParallelFill calls work(i) for every i in [0, n), spreading the calls over
// the available hardware threads. Each index must write only its own output.
void ParallelFill(std::size_t n, const std::function<void(std::size_t)>& work);

// Concat returns the concatenation of parts.
Bytes Concat(std::initializer_list<ByteSpan> parts);

namespace detail {
// Fail reports a violated precondition and aborts. Preconditions are the
// BIP's entry assertions; the public SHRINCS functions never violate them
// for inputs of the right lengths.
[[noreturn]] void Fail(const char* msg);
} // namespace detail

} // namespace hashsig

#define HASHSIG_REQUIRE(cond, msg)              \
    do {                                        \
        if (!(cond)) ::hashsig::detail::Fail(msg); \
    } while (0)

#endif // HASHSIG_UTIL_H
