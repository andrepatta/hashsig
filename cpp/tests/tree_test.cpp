// Checks xmss.json, fxmss.json, fors.json and slhdsa.json: the trees of
// the stateless and stateful components and SLH-DSA.

#include "test.h"

#include <hashsig/fors.h>
#include <hashsig/fxmss.h>
#include <hashsig/slhdsa.h>
#include <hashsig/xmss.h>

#include <set>

using namespace hashsig;
using test::HexField;
using test::Str;
using test::U64;

namespace {

std::uint8_t U8(const UniValue& c, const char* k) { return static_cast<std::uint8_t>(U64(c, k)); }
std::uint32_t U32(const UniValue& c, const char* k) { return static_cast<std::uint32_t>(U64(c, k)); }

} // namespace

TEST(xmss_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("xmss")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        const hash::Ctx hc(HexField(c, "pk_seed"));
        const Bytes sk = HexField(c, "sk_seed");
        const std::uint8_t layer = U8(c, "layer");
        const std::uint64_t tree = U64(c, "tree_address");
        if (kind == "node") {
            CHECK_EQ_BYTES(xmss::Node(hc, sk, U32(c, "node_index"), U32(c, "node_height"), layer, tree),
                           HexField(c, "expected"));
        } else if (kind == "sign") {
            const Bytes msg = HexField(c, "message");
            const std::uint32_t kp = U32(c, "keypair_index");
            auto [sig, root] = xmss::SignWithRoot(hc, msg, sk, kp, layer, tree);
            CHECK_EQ_BYTES(sig, HexField(c, "signature"));
            CHECK_EQ_BYTES(root, HexField(c, "root"));
            CHECK_EQ_BYTES(xmss::Sign(hc, msg, sk, kp, layer, tree), sig);
            CHECK_EQ_BYTES(xmss::PubkeyFromSig(hc, kp, sig, msg, layer, tree), HexField(c, "root"));
        } else {
            REQUIRE(!"unknown kind");
        }
    }
    for (const char* k : {"node", "sign"}) CHECK(seen.count(k) == 1);
}

TEST(fxmss_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("fxmss")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        const hash::Ctx hc(HexField(c, "pk_seed"));
        const Bytes sk = HexField(c, "sk_seed");
        const std::uint8_t shape = U8(c, "tree_shape");
        const std::uint8_t depth = U8(c, "tree_depth");
        if (kind == "root") {
            CHECK_EQ_BYTES(fxmss::Node(hc, sk, 0, FXMSS_HEIGHT, shape, depth), HexField(c, "expected"));
        } else if (kind == "node") {
            CHECK_EQ_BYTES(fxmss::Node(hc, sk, U64(c, "node_index"), U8(c, "node_height"), shape, depth),
                           HexField(c, "expected"));
        } else if (kind == "sign") {
            const Bytes d = HexField(c, "digest");
            const std::uint64_t li = U64(c, "leaf_index");
            const std::uint8_t lh = U8(c, "leaf_height");
            auto sig = fxmss::Sign(hc, d, sk, li, lh, shape, depth);
            REQUIRE(sig.ok());
            CHECK_EQ_BYTES(sig.value(), HexField(c, "signature"));
            CHECK(sig.value().size() == fxmss::SignatureSize(lh));
            const auto root = fxmss::PubkeyFromSig(hc, li, lh, sig.value(), d);
            REQUIRE(root.has_value());
            CHECK_EQ_BYTES(*root, HexField(c, "root"));
        } else {
            REQUIRE(!"unknown kind");
        }
    }
    for (const char* k : {"root", "node", "sign"}) CHECK(seen.count(k) == 1);
}

TEST(fors_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("fors")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        const hash::Ctx hc(HexField(c, "pk_seed"));
        const Bytes sk = HexField(c, "sk_seed");
        const std::uint8_t layer = U8(c, "layer");
        const std::uint64_t tree = U64(c, "tree_address");
        const std::uint32_t kp = U32(c, "keypair_index");
        if (kind == "node") {
            CHECK_EQ_BYTES(fors::Node(hc, sk, U32(c, "node_index"), U32(c, "node_height"), layer, tree, kp),
                           HexField(c, "expected"));
        } else if (kind == "sk_gen") {
            CHECK_EQ_BYTES(fors::SkGen(hc, sk, layer, tree, kp, U32(c, "node_index")), HexField(c, "expected"));
        } else if (kind == "sign") {
            const Bytes d = HexField(c, "digest");
            const Bytes sig = fors::Sign(hc, d, sk, layer, tree, kp);
            CHECK_EQ_BYTES(sig, HexField(c, "signature"));
            CHECK_EQ_BYTES(fors::PubkeyFromSig(hc, sig, d, layer, tree, kp), HexField(c, "pubkey"));
        } else {
            REQUIRE(!"unknown kind");
        }
    }
    for (const char* k : {"node", "sk_gen", "sign"}) CHECK(seen.count(k) == 1);
}

TEST(slhdsa_vectors)
{
    std::set<std::string> seen;
    for (const UniValue& c : test::LoadCases("slhdsa")) {
        const std::string kind = Str(c, "kind");
        test::ContextGuard ctx(Str(c, "name"));
        seen.insert(kind);
        if (kind == "digest_message") {
            const auto md = slhdsa::DigestMessage(HexField(c, "R"), HexField(c, "pk_seed"), HexField(c, "root"),
                                                  HexField(c, "message"));
            CHECK_EQ_BYTES(md.fors_digest, HexField(c, "fors_digest"));
            CHECK(md.tree_index == U64(c, "tree_index"));
            CHECK(md.leaf_index == U64(c, "leaf_index"));
        } else if (kind == "sign") {
            const Bytes msg = HexField(c, "message");
            const Bytes ctx_bytes = HexField(c, "ctx");
            const Bytes pk_seed = HexField(c, "pk_seed");
            const Bytes sl_root = HexField(c, "sl_root");
            std::optional<slhdsa::OptRand> opt;
            if (auto o = test::OptHexField(c, "opt_rand")) {
                REQUIRE(o->size() == N);
                opt.emplace();
                std::copy(o->begin(), o->end(), opt->begin());
            }
            const hash::Ctx hc(pk_seed);
            CHECK_EQ_BYTES(slhdsa::Root(hc, HexField(c, "sk_seed")), sl_root);
            auto sig = slhdsa::Sign(msg, ctx_bytes, HexField(c, "sk_seed"), HexField(c, "sk_prf"), pk_seed, sl_root,
                                    opt);
            REQUIRE(sig.ok());
            CHECK_EQ_BYTES(sig.value(), HexField(c, "signature"));
            CHECK(slhdsa::Verify(msg, sig.value(), ctx_bytes, pk_seed, sl_root));
        } else {
            REQUIRE(!"unknown kind");
        }
    }
    for (const char* k : {"digest_message", "sign"}) CHECK(seen.count(k) == 1);
}
