// hashsig/advisorylock.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// A StateIO wrapper holding an exclusive filesystem advisory lock, so two
// processes on one host cannot use the same state concurrently.
// shrincs::StatefulKey serializes signing within a process; this wrapper
// extends the exclusion across processes.
//
// The lock path is distinct from the state-file path on purpose:
// FileStateIO writes via write-to-tmp + rename, which would invalidate a
// lock taken on the state file itself. A separate "<state-path>.lock" file
// persists across renames.

#ifndef HASHSIG_ADVISORYLOCK_H
#define HASHSIG_ADVISORYLOCK_H

#include <hashsig/state.h>

#include <memory>
#include <string>

namespace hashsig::advisorylock {

// AdvisoryLockIO forwards Read and Write to an inner StateIO while holding
// an exclusive advisory lock on a lock file. Construct it with Open.
class AdvisoryLockIO final : public state::StateIO
{
public:
    // Open takes an exclusive non-blocking advisory lock (flock) on
    // lock_path, creating the file with mode 0600 if needed. It returns
    // Error::LockContended if another holder owns the lock (it does not
    // wait), Error::Unsupported on platforms without flock, Error::Io on
    // other failures, and Error::InvalidArgument for a null inner StateIO or
    // an empty lock_path.
    static Result<std::shared_ptr<AdvisoryLockIO>> Open(std::shared_ptr<state::StateIO> inner,
                                                        const std::string& lock_path);

    AdvisoryLockIO(const AdvisoryLockIO&) = delete;
    AdvisoryLockIO& operator=(const AdvisoryLockIO&) = delete;
    ~AdvisoryLockIO() override;

    // Read and Write forward to the inner StateIO; after Close they fail
    // with Error::InvalidArgument.
    Result<Bytes> Read() override;
    Status Write(ByteSpan data) override;

    // Close releases the lock. It is idempotent. Destruction also closes.
    void Close();

private:
    AdvisoryLockIO(std::shared_ptr<state::StateIO> inner, int fd) : inner_(std::move(inner)), fd_(fd) {}

    std::shared_ptr<state::StateIO> inner_;
    int fd_;
};

} // namespace hashsig::advisorylock

#endif // HASHSIG_ADVISORYLOCK_H
