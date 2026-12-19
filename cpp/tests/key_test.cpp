// Checks StatefulKey and RestoredKey: store-then-sign, exhaustion,
// refusal to start over existing state or without state, serialized
// signing, and stateless-only restored keys.

#include "test.h"

#include <hashsig/filestate.h>
#include <hashsig/key.h>

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <mutex>
#include <set>
#include <thread>

#include <sys/wait.h>
#include <unistd.h>

using namespace hashsig;
using namespace hashsig::shrincs;

namespace {

// MemIO is an in-memory StateIO that records every write and can be made to
// fail.
class MemIO final : public state::StateIO
{
public:
    Result<Bytes> Read() override
    {
        std::lock_guard<std::mutex> lock(mu);
        if (!data) return Error::NotFound;
        return *data;
    }

    Status Write(ByteSpan b) override
    {
        std::lock_guard<std::mutex> lock(mu);
        if (fail_next) {
            fail_next = false;
            return Error::Io;
        }
        data = Bytes(b.begin(), b.end());
        ++writes;
        return Ok();
    }

    std::mutex mu;
    std::optional<Bytes> data;
    int writes = 0;
    bool fail_next = false;
};

Seed TestSeed(std::uint8_t b)
{
    Seed s;
    for (std::size_t i = 0; i < s.size(); ++i) s[i] = static_cast<std::uint8_t>(b + i);
    return s;
}

Bytes B(const char* s) { return Bytes(s, s + std::char_traits<char>::length(s)); }

std::filesystem::path TempDir(const std::string& name)
{
    const auto dir = std::filesystem::temp_directory_path() /
                     ("hashsig-key-test-" + name + "-" + std::to_string(::getpid()));
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    return dir;
}

} // namespace

TEST(stateful_key_lifecycle)
{
    auto io = std::make_shared<MemIO>();
    const Structure st = Structure::Unbalanced(2);
    auto k = StatefulKey::Create(TestSeed(1), st, io);
    REQUIRE(k.ok());
    const PublicKey pk = k.value()->public_key();
    const Bytes msg = B("message");
    const Bytes ctx = B("bitcoin-tx");

    // Three stateful slots (depth+1), each persisted before signing.
    for (std::uint64_t i = 0; i < 3; ++i) {
        auto sig = k.value()->Sign(msg, ctx);
        REQUIRE(sig.ok());
        CHECK(sig.value()[0] != FXMSS_HEIGHT);
        CHECK(sig.value().size() <= SHRINCS_SF_SIGNATURE_SIZE_MAX);
        CHECK(Verify(msg, sig.value(), ctx, pk));
        auto ctr = k.value()->Counter();
        REQUIRE(ctr.ok());
        CHECK(ctr.value().counter == i + 1);
        CHECK(!ctr.value().exhausted);
    }
    // Leaves used up: stateless, counter untouched.
    const int writes = io->writes;
    auto sig = k.value()->Sign(msg, ctx);
    REQUIRE(sig.ok());
    CHECK(sig.value()[0] == FXMSS_HEIGHT);
    CHECK(sig.value().size() == SHRINCS_SL_SIGNATURE_SIZE);
    CHECK(Verify(msg, sig.value(), ctx, pk));
    CHECK(io->writes == writes);

    // Reopen from the same state.
    auto k2 = StatefulKey::Open(TestSeed(1), io);
    REQUIRE(k2.ok());
    CHECK(k2.value()->public_key() == pk);
    CHECK(k2.value()->structure() == st);
}

TEST(create_refuses_existing_state)
{
    auto io = std::make_shared<MemIO>();
    REQUIRE(StatefulKey::Create(TestSeed(2), Structure::Unbalanced(1), io).ok());
    auto again = StatefulKey::Create(TestSeed(2), Structure::Unbalanced(1), io);
    REQUIRE(!again.ok());
    CHECK(again.error() == Error::StateExists);
}

TEST(create_refuses_corrupted_state)
{
    // Unreadable stored bytes are still existing state; the key must not
    // overwrite them with counter 0.
    auto dir = TempDir("corrupt");
    const std::string path = (dir / "key.state").string();
    {
        std::FILE* f = std::fopen(path.c_str(), "wb");
        REQUIRE(f != nullptr);
        std::fputs("garbage", f);
        std::fclose(f);
    }
    auto k = StatefulKey::Create(TestSeed(2), Structure::Unbalanced(1), filestate::New(path));
    REQUIRE(!k.ok());
    CHECK(k.error() == Error::StateCorrupted);
    std::filesystem::remove_all(dir);
}

TEST(open_requires_state)
{
    auto k = StatefulKey::Open(TestSeed(3), std::make_shared<MemIO>());
    REQUIRE(!k.ok());
    CHECK(k.error() == Error::StateMissing);
}

TEST(open_rejects_other_key)
{
    auto io = std::make_shared<MemIO>();
    REQUIRE(StatefulKey::Create(TestSeed(4), Structure::Unbalanced(1), io).ok());
    auto k = StatefulKey::Open(TestSeed(5), io);
    REQUIRE(!k.ok());
    CHECK(k.error() == Error::StateCorrupted);
}

TEST(null_state_io_rejected)
{
    CHECK(StatefulKey::Create(TestSeed(6), Structure::Unbalanced(1), nullptr).error() == Error::InvalidArgument);
    CHECK(StatefulKey::Open(TestSeed(6), nullptr).error() == Error::InvalidArgument);
}

TEST(sign_refuses_corrupted_state)
{
    auto io = std::make_shared<MemIO>();
    auto k = StatefulKey::Create(TestSeed(6), Structure::Unbalanced(1), io);
    REQUIRE(k.ok());
    (*io->data)[io->data->size() - 9] = 0x80; // unknown flag bit
    auto s1 = k.value()->Sign(B("m"), {});
    REQUIRE(!s1.ok());
    CHECK(s1.error() == Error::StateCorrupted);
    io->data->resize(10);
    auto s2 = k.value()->Sign(B("m"), {});
    REQUIRE(!s2.ok());
    CHECK(s2.error() == Error::StateCorrupted);
    io->data.reset();
    auto s3 = k.value()->Sign(B("m"), {});
    REQUIRE(!s3.ok());
    CHECK(s3.error() == Error::StateCorrupted);
}

// A failed state write must not produce a signature (store, then sign).
TEST(sign_stores_before_signing)
{
    auto io = std::make_shared<MemIO>();
    auto k = StatefulKey::Create(TestSeed(7), Structure::Unbalanced(1), io);
    REQUIRE(k.ok());
    io->fail_next = true;
    auto sig = k.value()->Sign(B("m"), {});
    CHECK(!sig.ok());
    auto ctr = k.value()->Counter();
    REQUIRE(ctr.ok());
    CHECK(ctr.value().counter == 0);
}

// At the end of the 64-bit counter range the key records exhaustion before
// using the last counter, and an exhausted key signs statelessly.
TEST(exhaustion)
{
    constexpr std::uint64_t MAX = std::numeric_limits<std::uint64_t>::max();
    const CounterState a = shrincs::detail::Advance(MAX - 1);
    CHECK(a.counter == MAX && !a.exhausted);
    const CounterState b = shrincs::detail::Advance(MAX);
    CHECK(b.counter == MAX && b.exhausted);

    auto io = std::make_shared<MemIO>();
    auto k = StatefulKey::Create(TestSeed(8), Structure::Balanced(1), io);
    REQUIRE(k.ok());
    // Rewrite the record: counter 0, exhaustion flag set.
    (*io->data)[STATE_LEN - 9] = STATE_FLAG_EXHAUSTED;
    const int writes = io->writes;
    auto sig = k.value()->Sign(B("m"), {});
    REQUIRE(sig.ok());
    CHECK(sig.value()[0] == FXMSS_HEIGHT);
    CHECK(io->writes == writes);
    auto ctr = k.value()->Counter();
    REQUIRE(ctr.ok());
    CHECK(ctr.value().exhausted);
}

// A counter beyond the tree's leaves selects no leaf: the key signs
// statelessly and leaves the state untouched.
TEST(out_of_range_counter_signs_statelessly)
{
    auto io = std::make_shared<MemIO>();
    auto k = StatefulKey::Create(TestSeed(9), Structure::Balanced(1), io);
    REQUIRE(k.ok());
    for (std::size_t i = 0; i < 8; ++i) (*io->data)[STATE_LEN - 8 + i] = 0xFF;
    const int writes = io->writes;
    auto sig = k.value()->Sign(B("m"), {});
    REQUIRE(sig.ok());
    CHECK(sig.value()[0] == FXMSS_HEIGHT);
    CHECK(io->writes == writes);
}

TEST(concurrent_signing_uses_distinct_leaves)
{
    auto io = std::make_shared<MemIO>();
    auto k = StatefulKey::Create(TestSeed(9), Structure::Balanced(3), io);
    REQUIRE(k.ok());
    StatefulKey& key = *k.value();
    const PublicKey pk = key.public_key();
    std::vector<Bytes> sigs(8);
    std::atomic<int> errors{0};
    std::vector<std::thread> threads;
    for (std::size_t i = 0; i < sigs.size(); ++i) {
        threads.emplace_back([&, i] {
            const std::uint8_t m[1] = {static_cast<std::uint8_t>(i)};
            auto s = key.Sign(m, {});
            if (!s.ok()) {
                ++errors;
                return;
            }
            sigs[i] = std::move(s).value();
        });
    }
    for (auto& t : threads) t.join();
    REQUIRE(errors == 0);
    std::set<std::uint8_t> used;
    for (std::size_t i = 0; i < sigs.size(); ++i) {
        const std::uint8_t m[1] = {static_cast<std::uint8_t>(i)};
        CHECK(Verify(m, sigs[i], {}, pk));
        REQUIRE(sigs[i].size() > 17);
        CHECK(sigs[i][0] != FXMSS_HEIGHT);
        // Depth 3: a 1-byte leaf index after the indicator and R.
        CHECK(used.insert(sigs[i][17]).second);
    }
    auto ctr = key.Counter();
    REQUIRE(ctr.ok());
    CHECK(ctr.value().counter == 8);
}

TEST(restored_key_signs_statelessly)
{
    auto io = std::make_shared<MemIO>();
    auto k = StatefulKey::Create(TestSeed(10), Structure::Unbalanced(4), io);
    REQUIRE(k.ok());
    auto r = RestoredKey::Restore(TestSeed(10), Structure::Unbalanced(4));
    REQUIRE(r.ok());
    CHECK(r.value()->public_key() == k.value()->public_key());
    auto sig = r.value()->Sign(B("m"), B("c"));
    REQUIRE(sig.ok());
    CHECK(sig.value()[0] == FXMSS_HEIGHT);
    CHECK(Verify(B("m"), sig.value(), B("c"), r.value()->public_key()));
    // Fresh randomness: two stateless signatures differ.
    auto sig2 = r.value()->Sign(B("m"), B("c"));
    REQUIRE(sig2.ok());
    CHECK(sig.value() != sig2.value());
}

TEST(stateful_key_with_file_state)
{
    auto dir = TempDir("file");
    const std::string path = (dir / "key.state").string();
    {
        auto k = StatefulKey::Create(TestSeed(11), Structure::Unbalanced(1), filestate::New(path));
        REQUIRE(k.ok());
        REQUIRE(k.value()->Sign(B("m"), {}).ok());
    }
    auto k2 = StatefulKey::Open(TestSeed(11), filestate::New(path));
    REQUIRE(k2.ok());
    auto ctr = k2.value()->Counter();
    REQUIRE(ctr.ok());
    CHECK(ctr.value().counter == 1);
    std::filesystem::remove_all(dir);
}

// Several processes open the same state file, each with its own FileStateIO
// and StatefulKey as separate wallet processes would, and sign at the same
// moment. No counter may be handed out twice. For an unbalanced tree the
// first signature byte (the leaf height) identifies the counter.
TEST(file_state_excludes_other_processes)
{
    constexpr int PROCS = 4;
    constexpr int SIGS = 25;
    auto dir = TempDir("procs");
    const std::string path = (dir / "key.state").string();
    {
        auto k = StatefulKey::Create(TestSeed(21), Structure::Unbalanced(200), filestate::New(path));
        REQUIRE(k.ok());
    }
    int start[2];
    int out[2];
    REQUIRE(::pipe(start) == 0);
    REQUIRE(::pipe(out) == 0);
    std::vector<pid_t> children;
    for (int p = 0; p < PROCS; ++p) {
        const pid_t pid = ::fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            ::close(start[1]);
            ::close(out[0]);
            auto k = StatefulKey::Open(TestSeed(21), filestate::New(path));
            if (!k.ok()) ::_exit(2);
            char go;
            if (::read(start[0], &go, 1) != 0) ::_exit(3); // wait for the parent to close the pipe
            for (int i = 0; i < SIGS; ++i) {
                const Bytes msg{static_cast<std::uint8_t>(p), static_cast<std::uint8_t>(i)};
                auto sig = k.value()->Sign(msg, {});
                if (!sig.ok()) ::_exit(4);
                if (::write(out[1], sig.value().data(), 1) != 1) ::_exit(5);
            }
            ::_exit(0);
        }
        children.push_back(pid);
    }
    ::close(start[0]);
    ::close(out[1]);
    ::close(start[1]); // every child starts signing now
    std::vector<std::uint8_t> heights;
    std::uint8_t b;
    while (::read(out[0], &b, 1) == 1) heights.push_back(b);
    ::close(out[0]);
    for (pid_t pid : children) {
        int status = 0;
        REQUIRE(::waitpid(pid, &status, 0) == pid);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    CHECK(heights.size() == static_cast<std::size_t>(PROCS * SIGS));
    const std::set<std::uint8_t> distinct(heights.begin(), heights.end());
    CHECK(distinct.size() == heights.size());   // no one-time leaf signed twice
    CHECK(distinct.count(FXMSS_HEIGHT) == 0);   // all on the stateful path
    auto k = StatefulKey::Open(TestSeed(21), filestate::New(path));
    REQUIRE(k.ok());
    auto ctr = k.value()->Counter();
    REQUIRE(ctr.ok());
    CHECK(ctr.value().counter == static_cast<std::uint64_t>(PROCS * SIGS));
    std::filesystem::remove_all(dir);
}

// Two processes creating a key over the same state file cannot both start
// at counter 0: exactly one creation succeeds.
TEST(file_state_create_is_exclusive)
{
    constexpr int PROCS = 4;
    auto dir = TempDir("create");
    const std::string path = (dir / "key.state").string();
    int start[2];
    REQUIRE(::pipe(start) == 0);
    std::vector<pid_t> children;
    for (int p = 0; p < PROCS; ++p) {
        const pid_t pid = ::fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            ::close(start[1]);
            char go;
            if (::read(start[0], &go, 1) != 0) ::_exit(3);
            auto k = StatefulKey::Create(TestSeed(22), Structure::Unbalanced(8), filestate::New(path));
            if (k.ok()) ::_exit(0);
            ::_exit(k.error() == Error::StateExists ? 10 : 4);
        }
        children.push_back(pid);
    }
    ::close(start[0]);
    ::close(start[1]);
    int created = 0;
    int refused = 0;
    for (pid_t pid : children) {
        int status = 0;
        REQUIRE(::waitpid(pid, &status, 0) == pid);
        REQUIRE(WIFEXITED(status));
        if (WEXITSTATUS(status) == 0) ++created;
        if (WEXITSTATUS(status) == 10) ++refused;
    }
    CHECK(created == 1);
    CHECK(refused == PROCS - 1);
    std::filesystem::remove_all(dir);
}

// The stored state is shared with the Go implementation, so a state file
// written by one opens in the other. Both test suites pin the same file
// bytes: a UXMSS depth-1 key for seed TestSeed(11) after one stateful
// signature, i.e. version 1, structure (0, 1), the public key, no flags,
// counter 1, and the CRC32 trailer.
TEST(state_file_layout)
{
    auto dir = TempDir("layout");
    const std::string path = (dir / "key.state").string();
    auto k = StatefulKey::Create(TestSeed(11), Structure::Unbalanced(1), filestate::New(path));
    REQUIRE(k.ok());
    REQUIRE(k.value()->Sign(B("m"), {}).ok());
    std::FILE* f = std::fopen(path.c_str(), "rb");
    REQUIRE(f != nullptr);
    Bytes raw(STATE_LEN + state::CRC_LEN + 1);
    raw.resize(std::fread(raw.data(), 1, raw.size(), f));
    std::fclose(f);
    CHECK_EQ_BYTES(raw, test::Hex("0100012b2c2d2e2f303132333435363738393a4536ae3bec9dd1de7803b26872fe685860334f69e49020044450b50ac15832970000000000000000011bcc2d89"));
    CHECK_EQ_BYTES(ByteSpan(raw).subspan(3, PUBLIC_KEY_SIZE), k.value()->public_key());
    std::filesystem::remove_all(dir);
}

TEST(generate_seed)
{
    auto a = GenerateSeed();
    auto b = GenerateSeed();
    REQUIRE(a.ok());
    REQUIRE(b.ok());
    CHECK(a.value() != b.value());
}
