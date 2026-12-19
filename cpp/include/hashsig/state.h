// hashsig/state.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// The persistence contract used by the stateful signing key
// (shrincs::StatefulKey): the StateIO interface and the CRC trailer
// helpers a custom implementation needs to produce the canonical stored
// shape. Filesystem storage lives in hashsig/filestate.h; callers who route
// the blob through a keystore, database, HSM or encrypted file implement
// StateIO directly.
//
// Stored shape:
//
//   [N-byte body][4-byte CRC32-IEEE over body, big-endian]
//
// The CRC catches single-bit and partial-write corruption; the stateful key
// additionally checks the public key recorded in the body.

#ifndef HASHSIG_STATE_H
#define HASHSIG_STATE_H

#include <hashsig/result.h>
#include <hashsig/util.h>

#include <cstddef>
#include <cstdint>

namespace hashsig::state {

// CRC_LEN is the number of trailer bytes appended to each body.
inline constexpr std::size_t CRC_LEN = 4;

// StateIO loads and atomically rewrites a stateful key's state blob.
//
// Contract:
//   - Read returns the stored body, Error::NotFound when nothing is stored,
//     or Error::StateCorrupted when the stored bytes cannot be trusted.
//   - Write atomically replaces the stored body with data. It must be
//     durable: after it returns, a crash leaves either the new body or the
//     old one visible on the next Read, never a partial write.
//
// Implementations must be safe to call from one thread at a time;
// StatefulKey serializes its calls.
class StateIO
{
public:
    virtual ~StateIO() = default;
    virtual Result<Bytes> Read() = 0;
    virtual Status Write(ByteSpan data) = 0;
};

// LockableStateIO is a StateIO whose read-then-write sequences can be made
// exclusive against every other holder of the same stored state, in this
// process or another. shrincs::StatefulKey takes the lock around each
// read-advance-write of the counter (and around creation), so two holders
// of one state can never be handed the same counter.
//
// Contract:
//   - Lock returns Ok() once the caller is the only holder; it may wait a
//     bounded time and then fail with Error::LockContended. On failure the
//     lock is not held.
//   - Unlock releases the lock. It is only called after a successful Lock.
//
// A StateIO which is not lockable keeps the previous behavior: signing is
// serialized within one StatefulKey only.
class LockableStateIO : public StateIO
{
public:
    virtual Status Lock() = 0;
    virtual void Unlock() = 0;
};

// Crc32 is CRC-32/IEEE (the polynomial of zlib and Go's hash/crc32).
std::uint32_t Crc32(ByteSpan data);

// AppendCRC returns body with its CRC32-IEEE trailer appended.
Bytes AppendCRC(ByteSpan body);

// StripAndVerifyCRC is the inverse of AppendCRC. It returns the body
// without the trailer, or Error::StateCorrupted on a length or checksum
// error.
Result<Bytes> StripAndVerifyCRC(ByteSpan data);

} // namespace hashsig::state

#endif // HASHSIG_STATE_H
