// Checks wotstw.json and wotsc.json: the WOTS-TW and WOTS+C one-time
// signatures.

#include "test.h"

#include <hashsig/wotsc.h>
#include <hashsig/wotstw.h>

#include <set>

using namespace hashsig;
using test::HexField;
using test::Str;
using test::U64;

namespace {

template <typename A>
std::vector<std::uint64_t> Widen(const A& a)
{
    return std::vector<std::uint64_t>(a.begin(), a.end());
}

} // namespace

TEST(wotstw_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("wotstw")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        if (kind == "message_to_indexes") {
            CHECK(Widen(wotstw::MessageToIndexes(HexField(c, "message"))) == test::U64Array(test::Field(c, "expected")));
            continue;
        }
        const hash::Ctx hc(HexField(c, "pk_seed"));
        const auto layer = static_cast<std::uint8_t>(U64(c, "layer"));
        const std::uint64_t tree = U64(c, "tree_address");
        const auto kp = static_cast<std::uint32_t>(U64(c, "keypair_index"));
        if (kind == "chain_iter") {
            hash::Node node;
            const Bytes nb = HexField(c, "node");
            REQUIRE(nb.size() == N);
            std::copy(nb.begin(), nb.end(), node.begin());
            const hash::Node got = wotstw::ChainIter(hc, node, static_cast<std::uint32_t>(U64(c, "start")),
                                                     static_cast<std::uint32_t>(U64(c, "stop")), layer, tree, kp,
                                                     static_cast<std::uint32_t>(U64(c, "chain_index")));
            CHECK_EQ_BYTES(got, HexField(c, "expected"));
        } else if (kind == "sign") {
            const Bytes sk = HexField(c, "sk_seed");
            const Bytes msg = HexField(c, "message");
            const hash::Node pk = wotstw::PubkeyGen(hc, sk, layer, tree, kp);
            CHECK_EQ_BYTES(pk, HexField(c, "pubkey"));
            const Bytes sig = wotstw::Sign(hc, msg, sk, layer, tree, kp);
            CHECK_EQ_BYTES(sig, HexField(c, "signature"));
            CHECK_EQ_BYTES(wotstw::PubkeyFromSig(hc, sig, msg, layer, tree, kp), pk);
        } else {
            REQUIRE(!"unknown kind");
        }
    }
    for (const char* k : {"message_to_indexes", "chain_iter", "sign"}) CHECK(seen.count(k) == 1);
}

// The worked example of the BIP section "wots_tw_message_to_indexes": the
// message digits sum to 220, leaving checksum 480 - 220 = 260 = 0x104.
TEST(wotstw_bip_checksum_example)
{
    const std::uint32_t digits[32] = {10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13,
                                      10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13};
    std::uint8_t msg[16];
    for (int i = 0; i < 16; ++i) msg[i] = static_cast<std::uint8_t>((digits[2 * i] << 4) | digits[2 * i + 1]);
    const auto idx = wotstw::MessageToIndexes(msg);
    for (int i = 0; i < 32; ++i) CHECK(idx[static_cast<std::size_t>(i)] == digits[i]);
    CHECK(idx[32] == 1);
    CHECK(idx[33] == 0);
    CHECK(idx[34] == 4);
}

TEST(wotsc_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("wotsc")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        const hash::Ctx hc(HexField(c, "pk_seed"));
        const Bytes digest = HexField(c, "digest");
        const auto height = static_cast<std::uint8_t>(U64(c, "node_height"));
        const std::uint64_t index = U64(c, "node_index");
        if (kind == "map_digest") {
            const auto got =
                wotsc::MapDigest(hc, digest, height, index, static_cast<std::uint16_t>(U64(c, "counter")));
            const UniValue want = test::Field(c, "expected");
            CHECK(got.has_value() == !want.isNull());
            if (got && !want.isNull()) CHECK(Widen(*got) == test::U64Array(want));
        } else if (kind == "sign") {
            const Bytes sk = HexField(c, "sk_seed");
            const auto shape = static_cast<std::uint8_t>(U64(c, "tree_shape"));
            const auto depth = static_cast<std::uint8_t>(U64(c, "tree_depth"));
            auto grind = wotsc::GrindToConstantSum(hc, digest, height, index);
            REQUIRE(grind.ok());
            CHECK(grind.value().counter == U64(c, "counter"));
            CHECK(Widen(grind.value().indexes) == test::U64Array(test::Field(c, "indexes")));
            const hash::Node pk = wotsc::PubkeyGen(hc, sk, height, index, shape, depth);
            CHECK_EQ_BYTES(pk, HexField(c, "pubkey"));
            auto sig = wotsc::Sign(hc, digest, sk, height, index, shape, depth);
            REQUIRE(sig.ok());
            CHECK_EQ_BYTES(sig.value(), HexField(c, "signature"));
            const auto rec = wotsc::PubkeyFromSig(hc, sig.value(), digest, height, index);
            REQUIRE(rec.has_value());
            CHECK_EQ_BYTES(*rec, pk);
        } else if (kind == "pubkey_from_sig") {
            const auto got = wotsc::PubkeyFromSig(hc, HexField(c, "signature"), digest, height, index);
            const auto want = test::OptHexField(c, "expected");
            CHECK(got.has_value() == want.has_value());
            if (got && want) CHECK_EQ_BYTES(*got, *want);
        } else {
            REQUIRE(!"unknown kind");
        }
    }
    for (const char* k : {"map_digest", "sign", "pubkey_from_sig"}) CHECK(seen.count(k) == 1);
}
