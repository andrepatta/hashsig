// Checks every SHA-256 compression function this build and CPU offer:
// NIST known answers, and agreement with the portable function on inputs
// of every length up to 1000 bytes written in pieces.

#include "test.h"

#include <hashsig/hash.h>

#include <sha256.h>

#include <string>
#include <vector>

using namespace hashsig;

namespace {

std::string Digest(const std::vector<std::pair<const std::uint8_t*, std::size_t>>& parts)
{
    crypto::CSHA256 h;
    for (const auto& [p, n] : parts) h.Write(p, n);
    std::uint8_t out[32];
    h.Finalize(out);
    return test::ToHex(out);
}

std::string Digest(const std::string& s)
{
    return Digest({{reinterpret_cast<const std::uint8_t*>(s.data()), s.size()}});
}

// Restores automatic selection when a test ends.
struct RestoreSelection {
    ~RestoreSelection() { crypto::SHA256SelectImplementation(true); }
};

void CheckKnownAnswers()
{
    CHECK(Digest("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(Digest("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(Digest("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    CHECK(Digest(std::string(1000000, 'a')) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

} // namespace

TEST(sha256_known_answers_every_implementation)
{
    RestoreSelection restore;
    const std::string hw = crypto::SHA256SelectImplementation(true);
    std::fprintf(stderr, "  hardware selection: %s\n", hw.c_str());
    for (bool allow_hardware : {false, true}) {
        const std::string name = crypto::SHA256SelectImplementation(allow_hardware);
        test::ContextGuard ctx(name);
        CHECK(name == crypto::SHA256Implementation());
        CHECK(name == hash::Sha256Implementation());
        if (!allow_hardware) CHECK(name == "standard");
        CheckKnownAnswers();
    }
}

TEST(sha256_hardware_matches_portable)
{
    RestoreSelection restore;
    std::vector<std::uint8_t> data(1000);
    for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<std::uint8_t>((i * 131 + 17) ^ (i >> 3));
    auto digests = [&](bool allow_hardware) {
        crypto::SHA256SelectImplementation(allow_hardware);
        std::vector<std::string> out;
        for (std::size_t len = 0; len <= data.size(); ++len) {
            // Whole, and split at a point that moves across block boundaries.
            out.push_back(Digest({{data.data(), len}}));
            const std::size_t cut = (len * 37) % (len + 1);
            out.push_back(Digest({{data.data(), cut}, {data.data() + cut, len - cut}}));
        }
        return out;
    };
    const std::vector<std::string> portable = digests(false);
    const std::vector<std::string> selected = digests(true);
    REQUIRE(portable.size() == selected.size());
    std::size_t mismatches = 0;
    for (std::size_t i = 0; i < portable.size(); ++i) mismatches += portable[i] != selected[i];
    CHECK(mismatches == 0);
    // Split writes agree with whole writes.
    for (std::size_t i = 0; i < portable.size(); i += 2) CHECK(portable[i] == portable[i + 1]);
}
