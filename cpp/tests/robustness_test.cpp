// Malformed-input properties of Verify, after the SHRINCS BIP repository's
// fuzz tests: no truncation, extension, indicator byte, bit flip, random
// blob, wrong-length public key or over-long context makes a genuine
// signature verify. Also checks that leaf selection never maps two counters
// to one leaf. go/shrincs/robustness_test.go checks the same properties.

#include "test.h"

#include <hashsig/hash.h>
#include <hashsig/params.h>
#include <hashsig/shrincs.h>

#include <algorithm>
#include <set>
#include <string>
#include <utility>

using namespace hashsig;
using namespace hashsig::shrincs;

namespace {

// DetBytes returns n deterministic pseudo-random bytes: SHA-256 of label
// and a 4-byte big-endian block counter, concatenated.
Bytes DetBytes(const std::string& label, std::size_t n)
{
    Bytes out;
    const auto* l = reinterpret_cast<const std::uint8_t*>(label.data());
    for (std::uint32_t i = 0; out.size() < n; ++i) {
        const std::uint8_t ctr[4] = {std::uint8_t(i >> 24), std::uint8_t(i >> 16), std::uint8_t(i >> 8),
                                     std::uint8_t(i)};
        const auto h = hash::Sha256({ByteSpan(l, label.size()), ByteSpan(ctr, 4)});
        out.insert(out.end(), h.begin(), h.end());
    }
    out.resize(n);
    return out;
}

Bytes FlipBit(ByteSpan b, std::size_t bit)
{
    Bytes c(b.begin(), b.end());
    c[bit / 8] ^= std::uint8_t(0x80 >> (bit % 8));
    return c;
}

struct Fixture {
    Bytes msg{'f', 'u', 'z', 'z', '-', 'm', 'e'};
    PublicKey pk{};
    // "sf": UXMSS depth 3, counter 0. "sl": deterministic stateless.
    std::vector<std::pair<std::string, Bytes>> sigs;
};

const Fixture& GetFixture()
{
    static const Fixture f = [] {
        Fixture f;
        auto kp = Keygen(DetBytes("robustness/seed", SEED_SIZE), Structure::Unbalanced(3));
        REQUIRE(kp.ok());
        f.pk = kp.value().pk;
        auto sf = Sign(f.msg, {}, kp.value().sk, 0, std::nullopt);
        auto sl = Sign(f.msg, {}, kp.value().sk, std::nullopt, std::nullopt);
        REQUIRE(sf.ok() && sl.ok());
        REQUIRE(Verify(f.msg, sf.value(), {}, f.pk) && Verify(f.msg, sl.value(), {}, f.pk));
        REQUIRE(sl.value()[0] == FXMSS_HEIGHT && sf.value()[0] != FXMSS_HEIGHT);
        f.sigs = {{"sf", sf.value()}, {"sl", sl.value()}};
        return f;
    }();
    return f;
}

bool Accepts(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pk) { return Verify(msg, sig, ctx, pk); }

} // namespace

TEST(verify_rejects_truncated_and_extended)
{
    const Fixture& f = GetFixture();
    for (const auto& [path, sig] : f.sigs) {
        test::ContextGuard ctx(path);
        for (std::size_t n = 0; n < sig.size(); ++n) {
            CHECK(!Accepts(f.msg, ByteSpan(sig).first(n), {}, f.pk));
        }
        std::size_t i = 0;
        for (std::size_t n : {1, 16, 32, 1000, 8191}) {
            Bytes ext = sig;
            const Bytes tail = DetBytes("robustness/ext/" + path + "/" + std::to_string(i++), n);
            ext.insert(ext.end(), tail.begin(), tail.end());
            CHECK(!Accepts(f.msg, ext, {}, f.pk));
        }
        Bytes zero = sig;
        zero.push_back(0);
        CHECK(!Accepts(f.msg, zero, {}, f.pk));
    }
}

TEST(verify_rejects_other_indicators)
{
    const Fixture& f = GetFixture();
    for (const auto& [path, sig] : f.sigs) {
        test::ContextGuard ctx(path);
        for (int b = 0; b < 256; ++b) {
            if (b == sig[0]) continue;
            Bytes c = sig;
            c[0] = std::uint8_t(b);
            CHECK(!Accepts(f.msg, c, {}, f.pk));
        }
    }
}

TEST(verify_rejects_bit_flips)
{
    const Fixture& f = GetFixture();
    // Every bit of the stateful signature; stateless verification costs far
    // more, so its bits are sampled with a stride that visits the indicator,
    // R, FORS and every hypertree layer.
    for (const auto& [path, sig] : f.sigs) {
        test::ContextGuard ctx(path);
        const std::size_t stride = path == "sf" ? 1 : 97;
        for (std::size_t bit = 0; bit < 8 * sig.size(); bit += stride) {
            CHECK(!Accepts(f.msg, FlipBit(sig, bit), {}, f.pk));
        }
        for (std::size_t bit = 0; bit < 8 * f.pk.size(); bit += stride) {
            CHECK(!Accepts(f.msg, sig, {}, FlipBit(f.pk, bit)));
        }
        for (std::size_t bit = 0; bit < 8 * f.msg.size(); ++bit) {
            CHECK(!Accepts(FlipBit(f.msg, bit), sig, {}, f.pk));
        }
    }
}

TEST(verify_rejects_malformed_public_keys_and_contexts)
{
    const Fixture& f = GetFixture();
    for (const auto& [path, sig] : f.sigs) {
        test::ContextGuard ctx(path);
        for (std::size_t n = 0; n <= 2 * PUBLIC_KEY_SIZE; ++n) {
            CHECK(!Accepts(f.msg, sig, {}, DetBytes("robustness/pk", n)));
        }
        Bytes longer(f.pk.begin(), f.pk.end());
        longer.push_back(0);
        CHECK(!Accepts(f.msg, sig, {}, longer));
        CHECK(!Accepts(f.msg, sig, {}, ByteSpan(f.pk).first(PUBLIC_KEY_SIZE - 1)));
        for (std::size_t n : {MAX_CONTEXT_LEN + 1, std::size_t{1024}}) {
            CHECK(!Accepts(f.msg, sig, DetBytes("robustness/ctx", n), f.pk));
        }
    }
}

TEST(verify_rejects_random_signatures)
{
    const Fixture& f = GetFixture();
    for (std::size_t n = 0; n <= SHRINCS_SL_SIGNATURE_SIZE + 32; ++n) {
        CHECK(!Accepts(f.msg, DetBytes("robustness/sig", n), {}, f.pk));
    }
    // Random bodies behind every indicator byte, at the length that
    // indicator requires: a leaf at depth d needs a d-node authentication
    // path and a ceil(min(d, 64)/8)-byte leaf index.
    const auto sf_size = [](std::size_t depth) {
        return SHRINCS_SF_SIGNATURE_SIZE_MIN + ((std::min<std::size_t>(depth, 64) + 7) / 8 - 1) + N * (depth - 1);
    };
    REQUIRE(sf_size(1) == SHRINCS_SF_SIGNATURE_SIZE_MIN);
    REQUIRE(sf_size(FXMSS_HEIGHT) == SHRINCS_SF_SIGNATURE_SIZE_MAX);
    for (std::size_t h = 0; h <= FXMSS_HEIGHT; ++h) {
        Bytes sig = DetBytes("robustness/indicator",
                             h == FXMSS_HEIGHT ? SHRINCS_SL_SIGNATURE_SIZE : sf_size(FXMSS_HEIGHT - h));
        sig[0] = std::uint8_t(h);
        CHECK(!Accepts(f.msg, sig, {}, f.pk));
    }
}

TEST(leaf_selection_is_injective)
{
    const auto check = [](Structure st, std::uint64_t capacity) {
        test::ContextGuard ctx("structure " + std::to_string(st.shape) + "/" + std::to_string(st.depth));
        std::set<std::pair<std::uint64_t, std::uint8_t>> seen;
        for (std::uint64_t ctr = 0; ctr < capacity; ++ctr) {
            const auto leaf = SfLeafSelect(st, ctr);
            REQUIRE(leaf.has_value());
            REQUIRE(seen.insert({leaf->index, leaf->height}).second);
        }
        CHECK(!SfLeafSelect(st, capacity).has_value());
        CHECK(!SfLeafSelect(st, std::nullopt).has_value());
    };
    for (int d = 1; d <= 255; ++d) check(Structure::Unbalanced(std::uint8_t(d)), std::uint64_t(d) + 1);
    for (int d = 1; d <= 16; ++d) check(Structure::Balanced(std::uint8_t(d)), std::uint64_t{1} << d);
}
