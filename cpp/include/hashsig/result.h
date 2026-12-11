// hashsig/result.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Error values and the Result type returned by fallible operations.
// The first three errors are the BIP's error values; the others come from
// argument checking and state management.

#ifndef HASHSIG_RESULT_H
#define HASHSIG_RESULT_H

#include <utility>
#include <variant>

namespace hashsig {

enum class Error {
    // BIP InvalidFxmssStructure: an unknown FXMSS shape, a depth of zero,
    // or a balanced depth above BXMSS_MAX_DEPTH.
    InvalidFxmssStructure,
    // BIP ContextTooLong: a context longer than 255 bytes.
    ContextTooLong,
    // BIP WotsCGrindExhausted: no 16-bit WOTS+C counter yields the constant sum.
    WotsCGrindExhausted,
    // A fault countermeasure found two computations of the same value
    // disagreeing (BIP "Computation Faults"). No signature is returned.
    FaultDetected,
    // An argument has the wrong length.
    InvalidArgument,
    // A secret key is not the output of key generation for the seed and
    // structure it contains.
    InvalidSecretKey,
    // State already exists for a key being created.
    StateExists,
    // No state exists for a key being opened.
    StateMissing,
    // State is unreadable, inconsistent, or belongs to another key.
    StateCorrupted,
    // A StateIO found nothing stored.
    NotFound,
    // An advisory lock is held by another owner.
    LockContended,
    // The platform lacks a required facility (advisory locks, a CSPRNG).
    Unsupported,
    // An operating-system I/O call failed.
    Io,
};

// ErrorName returns the identifier of e, e.g. "InvalidFxmssStructure".
const char* ErrorName(Error e);

// Result<T> holds either a value or an Error.
template <typename T>
class [[nodiscard]] Result
{
public:
    Result(T value) : v_(std::in_place_index<0>, std::move(value)) {}
    Result(Error error) : v_(std::in_place_index<1>, error) {}

    bool ok() const { return v_.index() == 0; }
    explicit operator bool() const { return ok(); }

    // value() requires ok().
    T& value() & { return std::get<0>(v_); }
    const T& value() const& { return std::get<0>(v_); }
    T&& value() && { return std::get<0>(std::move(v_)); }

    // error() requires !ok().
    Error error() const { return std::get<1>(v_); }

private:
    std::variant<T, Error> v_;
};

// Status is the Result of an operation without a value.
struct Unit {};
using Status = Result<Unit>;
inline Status Ok() { return Unit{}; }

} // namespace hashsig

#endif // HASHSIG_RESULT_H
