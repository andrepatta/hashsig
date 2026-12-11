// Checks shrincs.json (key generation, leaf selection, signing and
// verification) and the SHA-256 compression counts stated in the BIP's
// "Performance" section.

#include "test.h"

#include <hashsig/hash.h>
#include <hashsig/shrincs.h>

#include <set>

using namespace hashsig;
using namespace hashsig::shrincs;
using test::HexField;
using test::Str;
using test::U64;

namespace {

Structure StructureField(const UniValue& c)
{
    const Bytes b = HexField(c, "sf_structure");
    REQUIRE(b.size() == 2);
    return Structure{b[0], b[1]};
}

std::optional<OptRand> OptRandField(const UniValue& c)
{
    auto o = test::OptHexField(c, "opt_rand");
    if (!o) return std::nullopt;
    REQUIRE(o->size() == OPT_RAND_SIZE);
    OptRand r;
    std::copy(o->begin(), o->end(), r.begin());
    return r;
}

void CheckError(const Result<Bytes>& r, const std::string& name)
{
    REQUIRE(!r.ok());
    CHECK(ErrorName(r.error()) == name);
}

} // namespace

TEST(shrincs_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("shrincs")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        if (kind == "keygen") {
            auto kp = Keygen(HexField(c, "seed"), StructureField(c));
            const UniValue err = test::Field(c, "error");
            if (!err.isNull()) {
                REQUIRE(!kp.ok());
                CHECK(ErrorName(kp.error()) == err.get_str());
                continue;
            }
            REQUIRE(kp.ok());
            CHECK_EQ_BYTES(kp.value().sk, HexField(c, "seckey"));
            CHECK_EQ_BYTES(kp.value().pk, HexField(c, "pubkey"));
            CHECK_EQ_BYTES(PubkeyFromSeckey(kp.value().sk), kp.value().pk);
            CHECK(ValidateSecretKey(kp.value().sk).ok());
        } else if (kind == "leaf_select") {
            const auto got = SfLeafSelect(StructureField(c), test::OptU64(c, "state_ctr"));
            const auto want_index = test::OptU64(c, "leaf_index");
            CHECK(got.has_value() == want_index.has_value());
            if (got && want_index) {
                CHECK(got->index == *want_index);
                CHECK(got->height == U64(c, "leaf_height"));
            }
        } else if (kind == "sign") {
            const Bytes msg = HexField(c, "message");
            const Bytes ctx_bytes = HexField(c, "ctx");
            auto sig = Sign(msg, ctx_bytes, HexField(c, "seckey"), test::OptU64(c, "state_ctr"), OptRandField(c));
            const UniValue err = test::Field(c, "error");
            if (!err.isNull()) {
                CheckError(sig, err.get_str());
                continue;
            }
            REQUIRE(sig.ok());
            CHECK_EQ_BYTES(sig.value(), HexField(c, "signature"));
            CHECK(Verify(msg, sig.value(), ctx_bytes, HexField(c, "pubkey")));
        } else if (kind == "verify") {
            const bool got = Verify(HexField(c, "message"), HexField(c, "signature"), HexField(c, "ctx"),
                                    HexField(c, "pubkey"));
            CHECK(got == test::Field(c, "expected").get_bool());
        } else {
            REQUIRE(!"unknown kind");
        }
    }
    for (const char* k : {"keygen", "leaf_select", "sign", "verify"}) CHECK(seen.count(k) == 1);
}

// The BIP's "Performance" section states exact SHA-256 compression counts
// (pk_seed midstate cached, 32-byte message, empty context). Counting
// compressions while running the implementation checks that it performs
// the same hash invocations the specification does.

TEST(keygen_compressions)
{
    const struct {
        const char* name;
        Structure st;
        std::uint64_t want;
    } cases[] = {
        {"UXMSS_31_KEYGEN_COMPRESSIONS", Structure::Unbalanced(31), 309054},
        {"UXMSS_255_KEYGEN_COMPRESSIONS", Structure::Unbalanced(255), 425982},
        {"BXMSS_5_KEYGEN_COMPRESSIONS", Structure::Balanced(5), 309054},
        {"BXMSS_8_KEYGEN_COMPRESSIONS", Structure::Balanced(8), 425982},
        {"BXMSS_10_KEYGEN_COMPRESSIONS", Structure::Balanced(10), 826878},
        {"BXMSS_12_KEYGEN_COMPRESSIONS", Structure::Balanced(12), 2430462},
    };
    const Seed seed{};
    for (const auto& c : cases) {
        test::ContextGuard ctx(c.name);
        hash::StartCounting();
        auto kp = Keygen(seed, c.st);
        const std::uint64_t got = hash::StopCounting();
        REQUIRE(kp.ok());
        CHECK(got == c.want);
    }
}

TEST(stateful_verify_compressions)
{
    Seed seed{};
    seed[0] = 1;
    const Bytes msg(32);
    auto kp = Keygen(seed, Structure::Unbalanced(255));
    REQUIRE(kp.ok());
    const struct {
        const char* name;
        std::uint64_t ctr;
        std::uint64_t want;
    } cases[] = {
        // Depth-1 leaf: the shortest authentication path.
        {"STATEFUL_VERIFY_COMPRESSIONS_MIN", 0, 255},
        // Depth-255 leaf: the longest authentication path.
        {"STATEFUL_VERIFY_COMPRESSIONS_MAX", 254, 509},
    };
    for (const auto& c : cases) {
        test::ContextGuard ctx(c.name);
        auto sig = Sign(msg, {}, kp.value().sk, c.ctr, std::nullopt);
        REQUIRE(sig.ok());
        hash::StartCounting();
        const bool ok = Verify(msg, sig.value(), {}, kp.value().pk);
        const std::uint64_t got = hash::StopCounting();
        CHECK(ok);
        CHECK(got == c.want);
    }
}

// The stateless verification cost depends on the signed message; every
// verification must fall within the BIP's stated range.
TEST(stateless_verify_compressions_in_range)
{
    Seed seed{};
    seed[0] = 2;
    auto kp = Keygen(seed, Structure::Unbalanced(1));
    REQUIRE(kp.ok());
    for (std::uint8_t i = 0; i < 3; ++i) {
        Bytes msg(32);
        msg[0] = i;
        auto sig = Sign(msg, {}, kp.value().sk, std::nullopt, std::nullopt);
        REQUIRE(sig.ok());
        hash::StartCounting();
        const bool ok = Verify(msg, sig.value(), {}, kp.value().pk);
        const std::uint64_t got = hash::StopCounting();
        CHECK(ok);
        CHECK(got >= 467 && got <= 2792);
    }
}

TEST(sign_rejects_long_context)
{
    Seed seed{};
    seed[0] = 13;
    auto kp = Keygen(seed, Structure::Unbalanced(1));
    REQUIRE(kp.ok());
    CheckError(Sign({}, Bytes(256), kp.value().sk, 0, std::nullopt), "ContextTooLong");
    CheckError(Sign({}, Bytes(256), kp.value().sk, std::nullopt, std::nullopt), "ContextTooLong");
    CHECK(Sign({}, Bytes(255), kp.value().sk, 0, std::nullopt).ok());
}

TEST(sign_rejects_bad_lengths)
{
    Seed seed{};
    CHECK(!Keygen(ByteSpan(seed).first(47), Structure::Unbalanced(1)).ok());
    auto kp = Keygen(seed, Structure::Unbalanced(1));
    REQUIRE(kp.ok());
    CheckError(Sign({}, {}, ByteSpan(kp.value().sk).first(81), 0, std::nullopt), "InvalidArgument");
    // A secret key whose structure bytes are invalid is rejected on both paths.
    SecretKey bad = kp.value().sk;
    bad[64] = 2;
    CheckError(Sign({}, {}, bad, 0, std::nullopt), "InvalidFxmssStructure");
    CheckError(Sign({}, {}, bad, std::nullopt, std::nullopt), "InvalidFxmssStructure");
}

TEST(validate_secret_key_rejects_tampering)
{
    Seed seed{};
    for (std::size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<std::uint8_t>(12 + i);
    auto kp = Keygen(seed, Structure::Unbalanced(1));
    REQUIRE(kp.ok());
    // sk_prf (bytes 16..31) is copied through by key generation, so only the
    // other fields are checkable.
    for (std::size_t i : {0, 40, 50, 64, 65, 70}) {
        SecretKey bad = kp.value().sk;
        bad[i] ^= 1;
        test::ContextGuard ctx("byte " + std::to_string(i));
        CHECK(!ValidateSecretKey(bad).ok());
    }
    CHECK(!ValidateSecretKey(ByteSpan(kp.value().sk).first(81)).ok());
}
