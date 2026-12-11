// Minimal test harness for the hashsig C++ tests: TEST cases registered at
// static-initialization time, CHECK (records a failure and continues) and
// REQUIRE (records a failure and ends the case), and helpers for the
// cross-language test vectors in test-vectors/*.json.

#ifndef HASHSIG_TESTS_TEST_H
#define HASHSIG_TESTS_TEST_H

#include <hashsig/util.h>

#include <univalue.h>

#include <cstdint>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace hashsig::test {

struct Case {
    const char* name;
    void (*fn)();
};

std::vector<Case>& Registry();

struct Register {
    Register(const char* name, void (*fn)()) { Registry().push_back({name, fn}); }
};

// Thrown by REQUIRE to end the current case.
struct Abort {};

void Fail(const char* file, int line, const std::string& msg);

// SetContext labels subsequent failure messages, e.g. with a vector case
// name. ContextGuard restores the previous label.
void SetContext(std::string ctx);
const std::string& Context();

class ContextGuard
{
public:
    explicit ContextGuard(std::string ctx) : prev_(Context()) { SetContext(std::move(ctx)); }
    ~ContextGuard() { SetContext(prev_); }

private:
    std::string prev_;
};

// Hex decodes a lowercase or uppercase hex string; it aborts the case on
// malformed input.
Bytes Hex(const std::string& s);
std::string ToHex(ByteSpan b);

// LoadCases reads test-vectors/<name>.json and returns its "cases" array.
std::vector<UniValue> LoadCases(const std::string& name);

// Field accessors for vector cases. Each aborts the case when the field is
// missing or of the wrong type.
const UniValue& Field(const UniValue& c, const std::string& key);
std::string Str(const UniValue& c, const std::string& key);
Bytes HexField(const UniValue& c, const std::string& key);
std::optional<Bytes> OptHexField(const UniValue& c, const std::string& key);
std::uint64_t U64(const UniValue& c, const std::string& key);
std::optional<std::uint64_t> OptU64(const UniValue& c, const std::string& key);
std::vector<std::uint64_t> U64Array(const UniValue& v);

} // namespace hashsig::test

#define HASHSIG_TEST_CAT2(a, b) a##b
#define HASHSIG_TEST_CAT(a, b) HASHSIG_TEST_CAT2(a, b)

#define TEST(name)                                                                     \
    static void name();                                                                \
    static ::hashsig::test::Register HASHSIG_TEST_CAT(register_, name)(#name, &name); \
    static void name()

#define CHECK(cond)                                                                   \
    do {                                                                              \
        if (!(cond)) ::hashsig::test::Fail(__FILE__, __LINE__, "CHECK(" #cond ")"); \
    } while (0)

#define REQUIRE(cond)                                                                   \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            ::hashsig::test::Fail(__FILE__, __LINE__, "REQUIRE(" #cond ")");          \
            throw ::hashsig::test::Abort{};                                             \
        }                                                                               \
    } while (0)

// CHECK_EQ_BYTES compares two byte sequences and prints both in hex on a
// mismatch. The operands are bound to references first, which extends the
// lifetime of temporaries for the whole check.
#define CHECK_EQ_BYTES(got, want)                                                                               \
    do {                                                                                                        \
        const auto& hashsig_got_ref_ = (got);                                                                   \
        const auto& hashsig_want_ref_ = (want);                                                                 \
        const ::hashsig::ByteSpan hashsig_got_(hashsig_got_ref_);                                               \
        const ::hashsig::ByteSpan hashsig_want_(hashsig_want_ref_);                                             \
        if (!std::equal(hashsig_got_.begin(), hashsig_got_.end(), hashsig_want_.begin(), hashsig_want_.end())) { \
            std::ostringstream hashsig_os_;                                                                     \
            hashsig_os_ << #got " != " #want ": got " << ::hashsig::test::ToHex(hashsig_got_).substr(0, 128)      \
                        << " (" << hashsig_got_.size() << " bytes), want "                                      \
                        << ::hashsig::test::ToHex(hashsig_want_).substr(0, 128) << " (" << hashsig_want_.size()  \
                        << " bytes)";                                                                           \
            ::hashsig::test::Fail(__FILE__, __LINE__, hashsig_os_.str());                                       \
        }                                                                                                       \
    } while (0)

#endif // HASHSIG_TESTS_TEST_H
