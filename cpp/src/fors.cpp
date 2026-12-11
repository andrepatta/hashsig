// UNAUDITED research-grade cryptography. See hashsig/fors.h.

#include <hashsig/fors.h>

#include <cstring>
#include <vector>

namespace hashsig::fors {
namespace {

using Levels = std::vector<std::vector<hash::Node>>;

hash::Node Leaf(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair,
                std::uint32_t node_index)
{
    const hash::Node sk = SkGen(c, sk_seed, layer, tree, keypair, node_index);
    return c.F(hash::ForsTree(layer, tree, keypair, 0, node_index), sk);
}

// Subtree returns every node of the subtree rooted at forest-wide
// (index, h); levels[k] holds the nodes at height k, left to right.
Levels Subtree(const hash::Ctx& c, ByteSpan sk_seed, std::uint32_t index, std::uint32_t h, std::uint8_t layer,
               std::uint64_t tree, std::uint32_t keypair)
{
    Levels levels(h + 1);
    const std::size_t width = std::size_t{1} << h;
    const std::uint32_t first = index << h;
    levels[0].resize(width);
    ParallelFill(width, [&](std::size_t i) {
        levels[0][i] = Leaf(c, sk_seed, layer, tree, keypair, first + static_cast<std::uint32_t>(i));
    });
    for (std::uint32_t k = 1; k <= h; ++k) {
        const auto& prev = levels[k - 1];
        auto& cur = levels[k];
        cur.resize(prev.size() / 2);
        const std::uint32_t base = index << (h - k);
        for (std::size_t j = 0; j < cur.size(); ++j) {
            cur[j] = c.H(hash::ForsTree(layer, tree, keypair, k, base + static_cast<std::uint32_t>(j)), prev[2 * j],
                         prev[2 * j + 1]);
        }
    }
    return levels;
}

std::vector<std::uint64_t> Indexes(ByteSpan digest)
{
    HASHSIG_REQUIRE(digest.size() == DIGEST_SIZE, "fors: digest has wrong length");
    return Base2b(digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT);
}

} // namespace

hash::Node SkGen(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair,
                 std::uint32_t node_index)
{
    return c.PRF(sk_seed, hash::ForsPrf(layer, tree, keypair, node_index));
}

hash::Node Node(const hash::Ctx& c, ByteSpan sk_seed, std::uint32_t node_index, std::uint32_t node_height,
                std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair)
{
    HASHSIG_REQUIRE(node_height <= SPHX_FORS_HEIGHT &&
                        node_index < (SPHX_FORS_COUNT << (SPHX_FORS_HEIGHT - node_height)),
                    "fors: node position out of range");
    return Subtree(c, sk_seed, node_index, node_height, layer, tree, keypair)[node_height][0];
}

Bytes Sign(const hash::Ctx& c, ByteSpan digest, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
           std::uint32_t keypair)
{
    const auto idx = Indexes(digest);
    Bytes sig(SIGNATURE_SIZE);
    for (std::uint32_t i = 0; i < SPHX_FORS_COUNT; ++i) {
        const Levels levels = Subtree(c, sk_seed, i, SPHX_FORS_HEIGHT, layer, tree, keypair);
        const auto leaf_idx = static_cast<std::uint32_t>(idx[i]);
        const std::uint32_t tree_idx = (i << SPHX_FORS_HEIGHT) + leaf_idx;
        const std::size_t off = i * N * (SPHX_FORS_HEIGHT + 1);
        const hash::Node sk = SkGen(c, sk_seed, layer, tree, keypair, tree_idx);
        std::memcpy(sig.data() + off, sk.data(), N);
        for (std::uint32_t j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            const hash::Node& sib = levels[j][(leaf_idx >> j) ^ 1];
            std::memcpy(sig.data() + off + N * (j + 1), sib.data(), N);
        }
    }
    return sig;
}

hash::Node Pubkey(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
                  std::uint32_t keypair)
{
    std::array<std::uint8_t, SPHX_FORS_COUNT * N> roots;
    for (std::uint32_t i = 0; i < SPHX_FORS_COUNT; ++i) {
        const hash::Node r = Node(c, sk_seed, i, SPHX_FORS_HEIGHT, layer, tree, keypair);
        std::memcpy(roots.data() + i * N, r.data(), N);
    }
    return c.Tk(hash::ForsRoots(layer, tree, keypair), roots);
}

hash::Node PubkeyFromSig(const hash::Ctx& c, ByteSpan sig, ByteSpan digest, std::uint8_t layer, std::uint64_t tree,
                         std::uint32_t keypair)
{
    HASHSIG_REQUIRE(sig.size() == SIGNATURE_SIZE, "fors: signature has wrong length");
    const auto idx = Indexes(digest);
    std::array<std::uint8_t, SPHX_FORS_COUNT * N> roots;
    for (std::uint32_t i = 0; i < SPHX_FORS_COUNT; ++i) {
        const std::size_t off = i * N * (SPHX_FORS_HEIGHT + 1);
        const std::uint32_t tree_idx = (i << SPHX_FORS_HEIGHT) + static_cast<std::uint32_t>(idx[i]);
        hash::Node node = c.F(hash::ForsTree(layer, tree, keypair, 0, tree_idx), sig.subspan(off, N));
        for (std::uint32_t j = 0; j < SPHX_FORS_HEIGHT; ++j) {
            const hash::ADRS parent = hash::ForsTree(layer, tree, keypair, j + 1, tree_idx >> (j + 1));
            const ByteSpan sib = sig.subspan(off + N * (j + 1), N);
            if ((tree_idx >> j) & 1) {
                node = c.H(parent, sib, node);
            } else {
                node = c.H(parent, node, sib);
            }
        }
        std::memcpy(roots.data() + i * N, node.data(), N);
    }
    return c.Tk(hash::ForsRoots(layer, tree, keypair), roots);
}

} // namespace hashsig::fors
