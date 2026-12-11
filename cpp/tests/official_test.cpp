// Checks the SHRINCS BIP's own test vectors: the CSV files `make
// official-vectors` generates from the third_party/shrincs-bip submodule,
// each matched against the SHA-256 fingerprint committed upstream. A vector
// file the BIP adds fails the test until it is handled here.

#include "test.h"

#include <hashsig/shrincs.h>

#include <string>
#include <vector>

using namespace hashsig;
using namespace hashsig::shrincs;
using test::Hex;

namespace {

const std::vector<std::string> SIGNATURE_COLUMNS_TAIL = {"pubkey", "message", "ctx", "opt_rand", "state_ctr",
                                                         "signature"};

std::vector<std::string> Columns(const std::string& first)
{
    std::vector<std::string> cols = {first};
    cols.insert(cols.end(), SIGNATURE_COLUMNS_TAIL.begin(), SIGNATURE_COLUMNS_TAIL.end());
    return cols;
}

std::optional<std::uint64_t> StateCtr(const std::string& cell)
{
    if (cell.empty()) return std::nullopt;
    std::size_t used = 0;
    const unsigned long long v = std::stoull(cell, &used, 10);
    REQUIRE(used == cell.size());
    return static_cast<std::uint64_t>(v);
}

std::optional<OptRand> OptRandCell(const std::string& cell)
{
    if (cell.empty()) return std::nullopt;
    const Bytes b = Hex(cell);
    REQUIRE(b.size() == OPT_RAND_SIZE);
    OptRand r;
    std::copy(b.begin(), b.end(), r.begin());
    return r;
}

void CheckKeygen()
{
    const auto rows = test::LoadOfficial("keygen", {"seed", "structure", "seckey", "pubkey"});
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        test::ContextGuard ctx("keygen row " + std::to_string(i) + " structure " + r[1]);
        const Bytes st = Hex(r[1]);
        REQUIRE(st.size() == 2);
        const Bytes seed = Hex(r[0]);
        auto kp = Keygen(seed, Structure{st[0], st[1]});
        REQUIRE(kp.ok());
        CHECK_EQ_BYTES(kp.value().sk, Hex(r[2]));
        CHECK_EQ_BYTES(kp.value().pk, Hex(r[3]));
    }
}

void CheckValid()
{
    const auto rows = test::LoadOfficial("signatures_valid", Columns("seckey"));
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        test::ContextGuard ctx("signatures_valid row " + std::to_string(i) + " state_ctr '" + r[5] + "'");
        const Bytes sk = Hex(r[0]), pk = Hex(r[1]), msg = Hex(r[2]), c = Hex(r[3]), want = Hex(r[6]);
        REQUIRE(sk.size() == SECRET_KEY_SIZE);
        SecretKey key;
        std::copy(sk.begin(), sk.end(), key.begin());
        CHECK_EQ_BYTES(PubkeyFromSeckey(key), pk);
        auto sig = Sign(msg, c, sk, StateCtr(r[5]), OptRandCell(r[4]));
        REQUIRE(sig.ok());
        CHECK_EQ_BYTES(sig.value(), want);
        CHECK(Verify(msg, want, c, pk));
    }
}

void CheckInvalid()
{
    const auto rows = test::LoadOfficial("signatures_invalid", Columns("comment"));
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        test::ContextGuard ctx("signatures_invalid row " + std::to_string(i) + ": " + r[0]);
        CHECK(!Verify(Hex(r[2]), Hex(r[6]), Hex(r[3]), Hex(r[1])));
    }
}

} // namespace

TEST(official_vectors)
{
    for (const std::string& name : test::OfficialNames()) {
        test::ContextGuard ctx(name);
        if (name == "keygen") {
            CheckKeygen();
        } else if (name == "signatures_valid") {
            CheckValid();
        } else if (name == "signatures_invalid") {
            CheckInvalid();
        } else {
            test::Fail(__FILE__, __LINE__, "BIP vector file " + name + ".csv is not handled");
        }
    }
}
