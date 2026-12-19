// hashsig/key.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// SHRINCS keys with state management (BIP "On Managing State").
//
// StatefulKey and RestoredKey are distinct types: a RestoredKey, made from
// a seed without its state, has no stateful signing path at all.

#ifndef HASHSIG_KEY_H
#define HASHSIG_KEY_H

#include <hashsig/shrincs.h>
#include <hashsig/state.h>

#include <memory>
#include <mutex>

namespace hashsig::shrincs {

// State record layout, stored through state::StateIO:
//
//   version (1) = 1
//   sf_structure (2)
//   public key (48)
//   flags (1): bit 0 set records exhaustion of the counter range
//   state counter (8, big-endian): stateful signatures issued so far
inline constexpr std::uint8_t STATE_VERSION = 1;
inline constexpr std::size_t STATE_LEN = 1 + 2 + PUBLIC_KEY_SIZE + 1 + 8;
inline constexpr std::uint8_t STATE_FLAG_EXHAUSTED = 0x01;

// GenerateSeed returns a fresh 48-byte key-generation seed from the
// operating system's CSPRNG.
Result<Seed> GenerateSeed();

struct CounterState {
    std::uint64_t counter;
    bool exhausted;
};

// StatefulKey is a SHRINCS key pair together with its persistent state
// counter. It signs on the stateful path while the counter selects a leaf
// and on the stateless path afterwards.
//
// Before each stateful signature it durably records the next counter (or,
// at the end of the 64-bit counter range, a record of exhaustion), and only
// then signs. Signing is serialized per key. If the StateIO is a
// state::LockableStateIO (filestate::FileStateIO is), the counter is read,
// advanced and stored under its lock, so other processes holding the same
// state never get the same counter; wrap the StateIO in
// advisorylock::AdvisoryLockIO to keep other processes out altogether.
class StatefulKey
{
public:
    // Create generates the key pair for seed and st and starts its state at
    // counter 0. It fails with Error::StateExists if io already holds state.
    // Use Open to resume an existing key, and RestoredKey to sign with a key
    // whose state is unavailable.
    static Result<std::unique_ptr<StatefulKey>> Create(ByteSpan seed, Structure st,
                                                       std::shared_ptr<state::StateIO> io);

    // Open resumes the key whose state io holds. It regenerates the key pair
    // from seed and the stored structure and checks it against the stored
    // public key: Error::StateMissing without state, Error::StateCorrupted
    // for a malformed record or another key's state.
    static Result<std::unique_ptr<StatefulKey>> Open(ByteSpan seed, std::shared_ptr<state::StateIO> io);

    StatefulKey(const StatefulKey&) = delete;
    StatefulKey& operator=(const StatefulKey&) = delete;
    ~StatefulKey();

    const PublicKey& public_key() const { return pk_; }
    Structure structure() const { return structure_; }

    // Counter returns the persisted state counter and whether exhaustion has
    // been recorded.
    Result<CounterState> Counter();

    // Sign signs msg under ctx. While the persisted counter selects a leaf
    // it first persists the advanced state and then signs statefully;
    // otherwise it signs statelessly with fresh randomness. If the state
    // cannot be read it returns Error::StateCorrupted and does not sign:
    // sign through RestoredKey instead.
    Result<Bytes> Sign(ByteSpan msg, ByteSpan ctx);

private:
    StatefulKey(const KeyPair& kp, Structure st, std::shared_ptr<state::StateIO> io);

    Result<CounterState> ReadState();
    Status WriteState(std::uint64_t counter, std::uint8_t flags);

    std::mutex mu_;
    SecretKey sk_;
    PublicKey pk_;
    Structure structure_;
    std::shared_ptr<state::StateIO> io_;
};

// RestoredKey is a SHRINCS key pair without state, e.g. regenerated from a
// seed backup. It signs only on the stateless path.
class RestoredKey
{
public:
    // Restore regenerates the key pair for seed and st.
    static Result<std::unique_ptr<RestoredKey>> Restore(ByteSpan seed, Structure st);

    RestoredKey(const RestoredKey&) = delete;
    RestoredKey& operator=(const RestoredKey&) = delete;
    ~RestoredKey();

    const PublicKey& public_key() const { return pk_; }

    // Sign signs msg under ctx on the stateless path with fresh randomness.
    Result<Bytes> Sign(ByteSpan msg, ByteSpan ctx) const;

private:
    explicit RestoredKey(const KeyPair& kp) : sk_(kp.sk), pk_(kp.pk) {}

    SecretKey sk_;
    PublicKey pk_;
};

namespace detail {
// Advance returns the state to persist before signing with counter: the
// next counter, or a record of exhaustion when counter is the last value of
// the 64-bit range.
CounterState Advance(std::uint64_t counter);
} // namespace detail

} // namespace hashsig::shrincs

#endif // HASHSIG_KEY_H
