// hashsig/filestate.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Filesystem-backed StateIO (POSIX).
//
// Persistence order (atomic, durable):
//
//  1. write body+CRC into <path>.tmp
//  2. fsync the tmp file
//  3. rename tmp -> path
//  4. fsync the parent directory (so the rename reaches the disk too)
//
// A crash before step 3 leaves only the untracked tmp file. A crash between
// steps 3 and 4 may, on some filesystems, present the rename as unapplied
// after reboot: Read then sees the old body. That is safe for a counter
// written before each signature, because the signature from the lost update
// was never released.
//
// Cross-process exclusion: FileStateIO is a state::LockableStateIO. Lock
// takes an exclusive flock on "<path>.lock" (the name advisorylock suggests,
// so both mechanisms exclude each other), which shrincs::StatefulKey holds
// across each read-advance-write of the counter. Two processes that open the
// same state file therefore never sign with the same counter.

#ifndef HASHSIG_FILESTATE_H
#define HASHSIG_FILESTATE_H

#include <hashsig/state.h>

#include <memory>
#include <string>

namespace hashsig::filestate {

// FileStateIO stores the body with a CRC32-IEEE trailer, written
// atomically via write-then-rename with a parent-directory fsync.
class FileStateIO final : public state::LockableStateIO
{
public:
    explicit FileStateIO(std::string path) : path_(std::move(path)) {}
    FileStateIO(const FileStateIO&) = delete;
    FileStateIO& operator=(const FileStateIO&) = delete;
    ~FileStateIO() override;

    const std::string& path() const { return path_; }

    // Read loads and CRC-verifies the file body: Error::NotFound if the file
    // is absent, Error::StateCorrupted on a CRC or length error. The body
    // length is checked by the caller against its own layout.
    Result<Bytes> Read() override;

    // Write calls WriteFile.
    Status Write(ByteSpan data) override;

    // Lock takes an exclusive advisory lock (flock) on "<path>.lock",
    // creating the parent directory and the lock file if needed. It waits up
    // to LOCK_WAIT_MS for another holder and then fails with
    // Error::LockContended; Error::Unsupported on platforms without flock.
    // It is not reentrant: StatefulKey serializes its calls.
    Status Lock() override;
    void Unlock() override;

    // How long Lock waits for another holder before giving up.
    static constexpr int LOCK_WAIT_MS = 10000;

private:
    std::string path_;
    int lock_fd_{-1};
};

// New returns a FileStateIO at path.
std::shared_ptr<state::StateIO> New(std::string path);

// WriteFile writes body to path durably with a CRC32 trailer, creating the
// parent directory (mode 0700) if needed. The file is created with mode 0600.
Status WriteFile(const std::string& path, ByteSpan body);

// ReadFile reads path and verifies the CRC32 trailer against the expected
// body length: Error::NotFound if absent, Error::StateCorrupted on any size
// or checksum mismatch.
Result<Bytes> ReadFile(const std::string& path, std::size_t expected_body_len);

} // namespace hashsig::filestate

#endif // HASHSIG_FILESTATE_H
