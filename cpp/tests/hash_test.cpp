// Checks constants.json and hash.json: parameters, derived constants,
// base_2b, ADRS layouts, tweakable hashes, PRFs, HMAC, message PRFs and
// message digests.

#include "test.h"

#include <hashsig/hash.h>

#include <map>
#include <set>

using namespace hashsig;
using test::HexField;
using test::Str;
using test::U64;

namespace {

const std::map<std::string, std::uint64_t>& Constants()
{
    static const std::map<std::string, std::uint64_t> m = {
        {"WOTS_C_CHAIN_BITS", WOTS_C_CHAIN_BITS},
        {"WOTS_TW_CHAIN_BITS", WOTS_TW_CHAIN_BITS},
        {"SPHX_LAYER_COUNT", SPHX_LAYER_COUNT},
        {"SPHX_XMSS_HEIGHT", SPHX_XMSS_HEIGHT},
        {"SPHX_FORS_HEIGHT", SPHX_FORS_HEIGHT},
        {"SPHX_FORS_COUNT", SPHX_FORS_COUNT},
        {"FXMSS_HEIGHT", FXMSS_HEIGHT},
        {"BXMSS_MAX_DEPTH", BXMSS_MAX_DEPTH},
        {"FXMSS_INDEX_BITS", FXMSS_INDEX_BITS},
        {"WOTS_TW_CHAIN_COUNT1", WOTS_TW_CHAIN_COUNT1},
        {"WOTS_TW_CHECKSUM_MAX", WOTS_TW_CHECKSUM_MAX},
        {"WOTS_TW_CHAIN_COUNT2", WOTS_TW_CHAIN_COUNT2},
        {"WOTS_TW_CHAIN_COUNT", WOTS_TW_CHAIN_COUNT},
        {"WOTS_TW_CHAINS_SIZE", WOTS_TW_CHAINS_SIZE},
        {"WOTS_C_CHAIN_COUNT", WOTS_C_CHAIN_COUNT},
        {"WOTS_C_CHAINS_SIZE", WOTS_C_CHAINS_SIZE},
        {"WOTS_C_CONSTANT_SUM", WOTS_C_CONSTANT_SUM},
        {"SPHX_XMSS_SIGNATURE_SIZE", SPHX_XMSS_SIGNATURE_SIZE},
        {"HYPERTREE_SIGNATURE_SIZE", HYPERTREE_SIGNATURE_SIZE},
        {"FXMSS_SIGNATURE_SIZE_MIN", FXMSS_SIGNATURE_SIZE_MIN},
        {"FXMSS_SIGNATURE_SIZE_MAX", FXMSS_SIGNATURE_SIZE_MAX},
        {"SHRINCS_SF_SIGNATURE_SIZE_MIN", SHRINCS_SF_SIGNATURE_SIZE_MIN},
        {"SHRINCS_SF_SIGNATURE_SIZE_MAX", SHRINCS_SF_SIGNATURE_SIZE_MAX},
        {"FORS_DIGEST_SIZE", FORS_DIGEST_SIZE},
        {"FORS_SIGNATURE_SIZE", FORS_SIGNATURE_SIZE},
        {"SPHX_TREE_INDEX_BITS", SPHX_TREE_INDEX_BITS},
        {"SPHX_DIGEST_TREE_INDEX_SIZE", SPHX_DIGEST_TREE_INDEX_SIZE},
        {"SPHX_DIGEST_LEAF_INDEX_SIZE", SPHX_DIGEST_LEAF_INDEX_SIZE},
        {"SPHX_DIGEST_PREFIX_SIZE", SPHX_DIGEST_PREFIX_SIZE},
        {"SPHX_SIGNATURE_SIZE", SPHX_SIGNATURE_SIZE},
        {"SHRINCS_SL_SIGNATURE_SIZE", SHRINCS_SL_SIGNATURE_SIZE},
        {"FXMSS_SHAPE_UNBALANCED", FXMSS_SHAPE_UNBALANCED},
        {"FXMSS_SHAPE_BALANCED", FXMSS_SHAPE_BALANCED},
        {"SL_WOTS_TW_HASH", SL_WOTS_TW_HASH},
        {"SL_WOTS_TW_PK", SL_WOTS_TW_PK},
        {"SL_XMSS_TREE", SL_XMSS_TREE},
        {"SL_FORS_TREE", SL_FORS_TREE},
        {"SL_FORS_ROOTS", SL_FORS_ROOTS},
        {"SL_WOTS_TW_PRF", SL_WOTS_TW_PRF},
        {"SL_FORS_PRF", SL_FORS_PRF},
        {"SF_WOTS_C_HASH", SF_WOTS_C_HASH},
        {"SF_WOTS_C_PK", SF_WOTS_C_PK},
        {"SF_FXMSS_TREE", SF_FXMSS_TREE},
        {"SF_WOTS_C_PRF", SF_WOTS_C_PRF},
        {"SF_WOTS_C_GRIND", SF_WOTS_C_GRIND},
    };
    return m;
}

hash::ADRS AdrsField(const UniValue& c)
{
    const Bytes b = HexField(c, "adrs");
    REQUIRE(b.size() == hash::ADRS_SIZE);
    hash::ADRS a;
    std::copy(b.begin(), b.end(), a.begin());
    return a;
}

hash::ADRS AdrsFromFields(const std::string& type, const UniValue& f)
{
    const auto h = static_cast<std::uint8_t>(U64(f, "height"));
    const std::uint64_t idx = U64(f, "index");
    auto u32 = [&](const char* k) { return static_cast<std::uint32_t>(U64(f, k)); };
    auto u8 = [&](const char* k) { return static_cast<std::uint8_t>(U64(f, k)); };
    if (type == "WotsTwHash") return hash::WotsTwHash(h, idx, u32("keypair_index"), u32("chain_index"), u32("hash_index"));
    if (type == "WotsTwPrf") return hash::WotsTwPrf(h, idx, u32("keypair_index"), u32("chain_index"));
    if (type == "WotsTwPk") return hash::WotsTwPk(h, idx, u32("keypair_index"));
    if (type == "XmssTree") return hash::XmssTree(h, idx, u32("tree_height"), u32("tree_index"));
    if (type == "ForsTree") return hash::ForsTree(h, idx, u32("keypair_index"), u32("tree_height"), u32("tree_index"));
    if (type == "ForsRoots") return hash::ForsRoots(h, idx, u32("keypair_index"));
    if (type == "ForsPrf") return hash::ForsPrf(h, idx, u32("keypair_index"), u32("tree_index"));
    if (type == "WotsCHash") return hash::WotsCHash(h, idx, u32("chain_index"), u32("hash_index"));
    if (type == "WotsCPrf") return hash::WotsCPrf(h, idx, u8("tree_shape"), u8("tree_depth"), u32("chain_index"));
    if (type == "WotsCPk") return hash::WotsCPk(h, idx);
    if (type == "WotsCGrind") return hash::WotsCGrind(h, idx);
    if (type == "FxmssTree") return hash::FxmssTree(h, idx);
    REQUIRE(!"unknown ADRS type");
    return {};
}

} // namespace

TEST(constants_vectors)
{
    const auto cases = test::LoadCases("constants");
    CHECK(cases.size() == Constants().size());
    for (const UniValue& c : cases) {
        const std::string name = Str(c, "name");
        test::ContextGuard ctx(name);
        const auto it = Constants().find(name);
        REQUIRE(it != Constants().end());
        CHECK(it->second == U64(c, "value"));
    }
}

TEST(hash_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("hash")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        if (kind == "base_2b") {
            const auto got = Base2b(HexField(c, "x"), static_cast<unsigned>(U64(c, "b")), U64(c, "out_len"));
            CHECK(got == test::U64Array(test::Field(c, "expected")));
            continue;
        }
        Bytes got;
        auto set = [&got](ByteSpan b) { got.assign(b.begin(), b.end()); };
        if (kind == "adrs") {
            set(AdrsFromFields(Str(c, "type"), test::Field(c, "fields")));
        } else if (kind == "F") {
            set(hash::Ctx(HexField(c, "pk_seed")).F(AdrsField(c), HexField(c, "m")));
        } else if (kind == "H") {
            const Bytes m = HexField(c, "m");
            REQUIRE(m.size() == 32);
            set(hash::Ctx(HexField(c, "pk_seed")).H(AdrsField(c), ByteSpan(m).first(16), ByteSpan(m).last(16)));
        } else if (kind == "T_sl") {
            set(hash::Ctx(HexField(c, "pk_seed")).TSl(AdrsField(c), HexField(c, "m")));
        } else if (kind == "T_sf") {
            set(hash::Ctx(HexField(c, "pk_seed")).TSf(AdrsField(c), HexField(c, "m")));
        } else if (kind == "T_k") {
            set(hash::Ctx(HexField(c, "pk_seed")).Tk(AdrsField(c), HexField(c, "m")));
        } else if (kind == "H_grind") {
            set(hash::Ctx(HexField(c, "pk_seed"))
                    .HGrind(AdrsField(c), HexField(c, "digest"), static_cast<std::uint16_t>(U64(c, "counter"))));
        } else if (kind == "PRF") {
            set(hash::Ctx(HexField(c, "pk_seed")).PRF(HexField(c, "sk_seed"), AdrsField(c)));
        } else if (kind == "hmac_sha256") {
            set(hash::HmacSha256(HexField(c, "key"), {HexField(c, "message")}));
        } else if (kind == "PRF_msg_sl") {
            set(hash::PRFMsgSl(HexField(c, "sk_prf"), HexField(c, "opt_rand"), HexField(c, "message")));
        } else if (kind == "PRF_msg_sf") {
            set(hash::PRFMsgSf(HexField(c, "sk_prf"), HexField(c, "pk_seed"),
                               static_cast<std::uint8_t>(U64(c, "leaf_height")), U64(c, "leaf_index"),
                               HexField(c, "message")));
        } else if (kind == "H_msg_sl") {
            set(hash::HMsgSl(HexField(c, "R"), HexField(c, "pk_seed"), HexField(c, "root"), HexField(c, "message")));
        } else if (kind == "H_msg_sf") {
            set(hash::HMsgSf(HexField(c, "R"), HexField(c, "pk_seed"), HexField(c, "root"),
                             static_cast<std::uint8_t>(U64(c, "leaf_height")), U64(c, "leaf_index"),
                             HexField(c, "message")));
        } else {
            REQUIRE(!"unknown kind");
        }
        CHECK_EQ_BYTES(got, HexField(c, "expected"));
    }
    for (const char* k : {"base_2b", "adrs", "F", "H", "T_sl", "T_sf", "T_k", "H_grind", "PRF", "hmac_sha256",
                          "PRF_msg_sl", "PRF_msg_sf", "H_msg_sl", "H_msg_sf"}) {
        test::ContextGuard ctx(k);
        CHECK(seen.count(k) == 1);
    }
}
