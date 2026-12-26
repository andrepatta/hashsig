// Checks the CRC helpers, FileStateIO and AdvisoryLockIO.

#include "test.h"

#include <hashsig/advisorylock.h>
#include <hashsig/filestate.h>

#include <filesystem>
#include <fstream>

#include <unistd.h>

using namespace hashsig;

namespace {

std::filesystem::path TempDir(const std::string& name)
{
    const auto dir = std::filesystem::temp_directory_path() /
                     ("hashsig-state-test-" + name + "-" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir;
}

Bytes ReadRaw(const std::filesystem::path& p)
{
    std::ifstream f(p, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void WriteRaw(const std::filesystem::path& p, ByteSpan b)
{
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
}

} // namespace

TEST(crc32_known_answer)
{
    // CRC-32/IEEE check value of "123456789".
    const char* s = "123456789";
    CHECK(state::Crc32(ByteSpan(reinterpret_cast<const std::uint8_t*>(s), 9)) == 0xCBF43926u);
}

TEST(crc_round_trip)
{
    const Bytes body = {1, 2, 3, 4, 5, 6, 7, 8};
    const Bytes wire = state::AppendCRC(body);
    CHECK(wire.size() == body.size() + state::CRC_LEN);
    auto got = state::StripAndVerifyCRC(wire);
    REQUIRE(got.ok());
    CHECK(got.value() == body);
}

TEST(crc_rejects_short_and_corrupted)
{
    const std::uint8_t one[1] = {1};
    CHECK(state::StripAndVerifyCRC(one).error() == Error::StateCorrupted);
    const Bytes body = {1, 2, 3, 4};
    Bytes wire = state::AppendCRC(body);
    wire.back() ^= 0xFF;
    CHECK(state::StripAndVerifyCRC(wire).error() == Error::StateCorrupted);
    wire = state::AppendCRC(body);
    wire[0] ^= 0xFF;
    CHECK(state::StripAndVerifyCRC(wire).error() == Error::StateCorrupted);
}

TEST(filestate_round_trip)
{
    const auto dir = TempDir("rt");
    const auto path = dir / "sub" / "state";
    filestate::FileStateIO io(path.string());
    CHECK(io.Read().error() == Error::NotFound);
    const Bytes body = {9, 8, 7};
    REQUIRE(io.Write(body).ok());
    auto got = io.Read();
    REQUIRE(got.ok());
    CHECK(got.value() == body);
    // The stored shape is body || CRC32-IEEE (big-endian).
    CHECK(ReadRaw(path) == state::AppendCRC(body));
    CHECK(!std::filesystem::exists(path.string() + ".tmp"));
    auto exact = filestate::ReadFile(path.string(), body.size());
    REQUIRE(exact.ok());
    CHECK(exact.value() == body);
    CHECK(filestate::ReadFile(path.string(), body.size() + 1).error() == Error::StateCorrupted);
    std::filesystem::remove_all(dir);
}

TEST(filestate_rejects_corruption)
{
    const auto dir = TempDir("corrupt");
    const auto path = dir / "state";
    filestate::FileStateIO io(path.string());
    REQUIRE(io.Write(Bytes{1, 2, 3, 4}).ok());
    Bytes raw = ReadRaw(path);
    raw[1] ^= 0x01;
    WriteRaw(path, raw);
    CHECK(io.Read().error() == Error::StateCorrupted);
    WriteRaw(path, Bytes{1, 2});
    CHECK(io.Read().error() == Error::StateCorrupted);
    std::filesystem::remove_all(dir);
}

// A directory that cannot be opened to sync it fails the write, rather than
// leaving the rename's durability unknown: until the parent directory is
// synced, a crash can undo the rename after the caller has signed.
TEST(filestate_write_fails_when_dir_cannot_be_synced)
{
    if (::geteuid() == 0) return; // root bypasses directory permissions
    const auto dir = TempDir("nosync");
    // Write and search permission let the rename succeed; without read
    // permission the directory cannot be opened to sync it.
    namespace fs = std::filesystem;
    fs::permissions(dir, fs::perms::owner_write | fs::perms::owner_exec);
    const Status st = filestate::WriteFile((dir / "state").string(), Bytes{1, 2, 3});
    fs::permissions(dir, fs::perms::owner_all);
    CHECK(!st.ok());
    if (!st.ok()) CHECK(st.error() == Error::Io);
    fs::remove_all(dir);
}

TEST(filestate_empty_path)
{
    filestate::FileStateIO io("");
    CHECK(io.Read().error() == Error::InvalidArgument);
    CHECK(io.Write(Bytes{1}).error() == Error::InvalidArgument);
}

TEST(advisorylock_happy_path)
{
    const auto dir = TempDir("lock");
    auto inner = filestate::New((dir / "state").string());
    auto lk = advisorylock::AdvisoryLockIO::Open(inner, (dir / "state.lock").string());
    REQUIRE(lk.ok());
    REQUIRE(lk.value()->Write(Bytes{5, 6}).ok());
    auto got = lk.value()->Read();
    REQUIRE(got.ok());
    CHECK(got.value() == (Bytes{5, 6}));
    lk.value()->Close();
    std::filesystem::remove_all(dir);
}

TEST(advisorylock_contention_and_release)
{
    const auto dir = TempDir("contend");
    auto inner = filestate::New((dir / "state").string());
    const std::string lock_path = (dir / "state.lock").string();
    auto a = advisorylock::AdvisoryLockIO::Open(inner, lock_path);
    REQUIRE(a.ok());
    // flock locks belong to the open file description, so a second open in
    // the same process contends.
    auto b = advisorylock::AdvisoryLockIO::Open(inner, lock_path);
    REQUIRE(!b.ok());
    CHECK(b.error() == Error::LockContended);
    a.value()->Close();
    a.value()->Close(); // idempotent
    CHECK(a.value()->Read().error() == Error::InvalidArgument);
    CHECK(a.value()->Write(Bytes{1}).error() == Error::InvalidArgument);
    auto c = advisorylock::AdvisoryLockIO::Open(inner, lock_path);
    CHECK(c.ok());
    std::filesystem::remove_all(dir);
}

TEST(advisorylock_rejects_bad_arguments)
{
    CHECK(advisorylock::AdvisoryLockIO::Open(nullptr, "/tmp/x.lock").error() == Error::InvalidArgument);
    CHECK(advisorylock::AdvisoryLockIO::Open(filestate::New("/tmp/x"), "").error() == Error::InvalidArgument);
}
