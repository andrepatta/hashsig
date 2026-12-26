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
// Write returns success only after all four steps complete, so a caller
// that signs after Write returns (StatefulKey does) signs only once the
// counter advance is durable. A crash before Write returns leaves the old
// body or the new one, never a partial write; either is safe, because
// nothing has been signed with the counter being stored yet. If any step
// fails, Write returns Error::Io and the caller must not sign.

#ifndef HASHSIG_FILESTATE_H
#define HASHSIG_FILESTATE_H

#include <hashsig/state.h>

#include <memory>
#include <string>

namespace hashsig::filestate {

// FileStateIO stores the body with a CRC32-IEEE trailer, written
// atomically via write-then-rename with a parent-directory fsync.
class FileStateIO final : public state::StateIO
{
public:
    explicit FileStateIO(std::string path) : path_(std::move(path)) {}

    const std::string& path() const { return path_; }

    // Read loads and CRC-verifies the file body: Error::NotFound if the file
    // is absent, Error::StateCorrupted on a CRC or length error. The body
    // length is checked by the caller against its own layout.
    Result<Bytes> Read() override;

    // Write calls WriteFile.
    Status Write(ByteSpan data) override;

private:
    std::string path_;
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
