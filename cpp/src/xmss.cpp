// UNAUDITED research-grade cryptography. See hashsig/xmss.h.

#include <hashsig/wotstw.h>
#include <hashsig/xmss.h>

#include <vector>

namespace hashsig::xmss {
namespace {

using Levels = std::vector<std::vector<hash::Node>>;

// Subtree returns every node of the subtree rooted at (index, h): levels[k]
// holds the 2^(h-k) nodes at height k, left to right.
Levels Subtree(const hash::Ctx& c, ByteSpan sk_seed, std::uint32_t index, std::uint32_t h, std::uint8_t layer,
               std::uint64_t tree)
{
    Levels levels(h + 1);
    const std::size_t width = std::size_t{1} << h;
    const std::uint32_t first = index << h;
    levels[0].resize(width);
    ParallelFill(width, [&](std::size_t i) {
        levels[0][i] = wotstw::PubkeyGen(c, sk_seed, layer, tree, first + static_cast<std::uint32_t>(i));
    });
    for (std::uint32_t k = 1; k <= h; ++k) {
        const auto& prev = levels[k - 1];
        auto& cur = levels[k];
        cur.resize(prev.size() / 2);
        const std::uint32_t base = index << (h - k);
        for (std::size_t j = 0; j < cur.size(); ++j) {
            cur[j] = c.H(hash::XmssTree(layer, tree, k, base + static_cast<std::uint32_t>(j)), prev[2 * j],
                         prev[2 * j + 1]);
        }
    }
    return levels;
}

} // namespace

hash::Node Node(const hash::Ctx& c, ByteSpan sk_seed, std::uint32_t node_index, std::uint32_t node_height,
                std::uint8_t layer, std::uint64_t tree)
{
    HASHSIG_REQUIRE(node_height <= SPHX_XMSS_HEIGHT && node_index < (1u << (SPHX_XMSS_HEIGHT - node_height)),
                    "xmss: node position out of range");
    return Subtree(c, sk_seed, node_index, node_height, layer, tree)[node_height][0];
}

std::pair<Bytes, hash::Node> SignWithRoot(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint32_t keypair,
                                          std::uint8_t layer, std::uint64_t tree)
{
    HASHSIG_REQUIRE(keypair < (1u << SPHX_XMSS_HEIGHT), "xmss: keypair index out of range");
    const Levels levels = Subtree(c, sk_seed, 0, SPHX_XMSS_HEIGHT, layer, tree);
    Bytes sig = wotstw::Sign(c, msg, sk_seed, layer, tree, keypair);
    sig.reserve(SIGNATURE_SIZE);
    for (std::uint32_t j = 0; j < SPHX_XMSS_HEIGHT; ++j) {
        const hash::Node& sib = levels[j][(keypair >> j) ^ 1];
        sig.insert(sig.end(), sib.begin(), sib.end());
    }
    return {std::move(sig), levels[SPHX_XMSS_HEIGHT][0]};
}

Bytes Sign(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint32_t keypair, std::uint8_t layer,
           std::uint64_t tree)
{
    return SignWithRoot(c, msg, sk_seed, keypair, layer, tree).first;
}

hash::Node PubkeyFromSig(const hash::Ctx& c, std::uint32_t keypair, ByteSpan sig, ByteSpan msg, std::uint8_t layer,
                         std::uint64_t tree)
{
    HASHSIG_REQUIRE(keypair < (1u << SPHX_XMSS_HEIGHT), "xmss: keypair index out of range");
    HASHSIG_REQUIRE(sig.size() == SIGNATURE_SIZE, "xmss: signature has wrong length");
    hash::Node node = wotstw::PubkeyFromSig(c, sig.first(wotstw::SIGNATURE_SIZE), msg, layer, tree, keypair);
    const ByteSpan auth = sig.subspan(wotstw::SIGNATURE_SIZE);
    for (std::uint32_t k = 0; k < SPHX_XMSS_HEIGHT; ++k) {
        const hash::ADRS parent = hash::XmssTree(layer, tree, k + 1, keypair >> (k + 1));
        const ByteSpan sib = auth.subspan(k * N, N);
        if ((keypair >> k) & 1) {
            node = c.H(parent, sib, node);
        } else {
            node = c.H(parent, node, sib);
        }
    }
    return node;
}

} // namespace hashsig::xmss
