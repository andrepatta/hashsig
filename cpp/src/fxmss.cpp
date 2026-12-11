// UNAUDITED research-grade cryptography. See hashsig/fxmss.h.

#include <hashsig/fxmss.h>
#include <hashsig/wotsc.h>

#include <vector>

namespace hashsig::fxmss {
namespace {

// Balanced subtrees up to this height are built leaf-parallel in one pass;
// taller ones recurse into their two children first.
constexpr unsigned MAX_FLAT_HEIGHT = 16;

constexpr unsigned HEIGHT = FXMSS_HEIGHT;

void CheckStructure(std::uint8_t shape, std::uint8_t depth)
{
    HASHSIG_REQUIRE(shape == FXMSS_SHAPE_UNBALANCED || shape == FXMSS_SHAPE_BALANCED, "fxmss: unknown tree shape");
    HASHSIG_REQUIRE(shape != FXMSS_SHAPE_BALANCED || depth <= FXMSS_INDEX_BITS,
                    "fxmss: balanced depth exceeds the index width");
}

// Shr is x >> n with the mathematical meaning for every n: an FXMSS leaf
// can sit up to 255 levels deep, and in C++ a shift by 64 or more is
// undefined rather than zero.
std::uint64_t Shr(std::uint64_t x, unsigned n) { return n >= 64 ? 0 : x >> n; }

bool IsLeaf(std::uint64_t index, unsigned node_depth, std::uint8_t shape, std::uint8_t depth)
{
    return node_depth == depth || (shape == FXMSS_SHAPE_UNBALANCED && index == 1);
}

// Spine computes the unbalanced spine node at node_depth (index 0). Its
// leaves are the right children at depths node_depth+1..depth and the
// leftmost node at depth; they are generated in parallel and folded
// bottom-up.
hash::Node Spine(const hash::Ctx& c, ByteSpan sk_seed, unsigned node_depth, std::uint8_t depth)
{
    const unsigned d = depth;
    const unsigned n = d - node_depth;
    // right[k] is the right child (index 1) at depth node_depth+1+k;
    // right[n] holds the leftmost leaf at depth d.
    std::vector<hash::Node> right(n + 1);
    ParallelFill(n + 1, [&](std::size_t i) {
        if (i == n) {
            right[n] = wotsc::PubkeyGen(c, sk_seed, static_cast<std::uint8_t>(HEIGHT - d), 0, FXMSS_SHAPE_UNBALANCED,
                                        depth);
            return;
        }
        const auto h = static_cast<std::uint8_t>(HEIGHT - (node_depth + 1 + i));
        right[i] = wotsc::PubkeyGen(c, sk_seed, h, 1, FXMSS_SHAPE_UNBALANCED, depth);
    });
    hash::Node node = right[n];
    for (unsigned k = n; k-- > 0;) {
        const unsigned parent_depth = node_depth + k;
        node = c.H(hash::FxmssTree(static_cast<std::uint8_t>(HEIGHT - parent_depth), 0), node, right[k]);
    }
    return node;
}

// Balanced computes the balanced-tree node at (index, node_depth).
hash::Node Balanced(const hash::Ctx& c, ByteSpan sk_seed, std::uint64_t index, unsigned node_depth, std::uint8_t depth)
{
    const unsigned sh = depth - node_depth;
    const auto h = static_cast<std::uint8_t>(HEIGHT - node_depth);
    if (sh > MAX_FLAT_HEIGHT) {
        const hash::Node l = Node(c, sk_seed, index << 1, h - 1, FXMSS_SHAPE_BALANCED, depth);
        const hash::Node r = Node(c, sk_seed, (index << 1) + 1, h - 1, FXMSS_SHAPE_BALANCED, depth);
        return c.H(hash::FxmssTree(h, index), l, r);
    }
    const auto leaf_height = static_cast<std::uint8_t>(HEIGHT - depth);
    const std::size_t width = std::size_t{1} << sh;
    const std::uint64_t first = index << sh;
    std::vector<hash::Node> level(width);
    ParallelFill(width, [&](std::size_t i) {
        level[i] = wotsc::PubkeyGen(c, sk_seed, leaf_height, first + i, FXMSS_SHAPE_BALANCED, depth);
    });
    for (unsigned k = 1; k <= sh; ++k) {
        std::vector<hash::Node> next(level.size() / 2);
        const std::uint64_t base = index << (sh - k);
        for (std::size_t j = 0; j < next.size(); ++j) {
            next[j] = c.H(hash::FxmssTree(static_cast<std::uint8_t>(leaf_height + k), base + j), level[2 * j],
                          level[2 * j + 1]);
        }
        level = std::move(next);
    }
    return level[0];
}

} // namespace

std::size_t SignatureSize(std::uint8_t leaf_height) { return wotsc::SIGNATURE_SIZE + N * (HEIGHT - leaf_height); }

hash::Node Node(const hash::Ctx& c, ByteSpan sk_seed, std::uint64_t node_index, std::uint8_t node_height,
                std::uint8_t tree_shape, std::uint8_t tree_depth)
{
    CheckStructure(tree_shape, tree_depth);
    const unsigned node_depth = HEIGHT - node_height;
    HASHSIG_REQUIRE(node_depth <= tree_depth, "fxmss: node below the tree depth");
    HASHSIG_REQUIRE(node_depth >= 64 || node_index < (std::uint64_t{1} << node_depth), "fxmss: node index out of range");
    HASHSIG_REQUIRE(tree_shape != FXMSS_SHAPE_UNBALANCED || node_index <= 1, "fxmss: unbalanced node off the spine");
    if (IsLeaf(node_index, node_depth, tree_shape, tree_depth)) {
        return wotsc::PubkeyGen(c, sk_seed, node_height, node_index, tree_shape, tree_depth);
    }
    if (tree_shape == FXMSS_SHAPE_UNBALANCED) return Spine(c, sk_seed, node_depth, tree_depth);
    return Balanced(c, sk_seed, node_index, node_depth, tree_depth);
}

Result<Bytes> Sign(const hash::Ctx& c, ByteSpan digest, ByteSpan sk_seed, std::uint64_t leaf_index,
                   std::uint8_t leaf_height, std::uint8_t tree_shape, std::uint8_t tree_depth)
{
    CheckStructure(tree_shape, tree_depth);
    const unsigned leaf_depth = HEIGHT - leaf_height;
    HASHSIG_REQUIRE(leaf_depth >= 1 && leaf_depth <= tree_depth, "fxmss: leaf depth out of range");
    HASHSIG_REQUIRE(leaf_depth >= 64 || leaf_index < (std::uint64_t{1} << leaf_depth), "fxmss: leaf index out of range");
    HASHSIG_REQUIRE(tree_shape != FXMSS_SHAPE_UNBALANCED || leaf_index <= 1, "fxmss: unbalanced leaf off the spine");
    HASHSIG_REQUIRE(IsLeaf(leaf_index, leaf_depth, tree_shape, tree_depth), "fxmss: position is not a leaf of this tree");

    auto sig = wotsc::Sign(c, digest, sk_seed, leaf_height, leaf_index, tree_shape, tree_depth);
    if (!sig) return sig.error();
    Bytes out = std::move(sig).value();
    out.reserve(SignatureSize(leaf_height));
    for (unsigned level = 0; level < leaf_depth; ++level) {
        const hash::Node sib = Node(c, sk_seed, Shr(leaf_index, level) ^ 1,
                                    static_cast<std::uint8_t>(leaf_height + level), tree_shape, tree_depth);
        out.insert(out.end(), sib.begin(), sib.end());
    }
    return out;
}

std::optional<hash::Node> PubkeyFromSig(const hash::Ctx& c, std::uint64_t leaf_index, std::uint8_t leaf_height,
                                        ByteSpan sig, ByteSpan digest)
{
    HASHSIG_REQUIRE(sig.size() == SignatureSize(leaf_height), "fxmss: signature has wrong length");
    auto node = wotsc::PubkeyFromSig(c, sig.first(wotsc::SIGNATURE_SIZE), digest, leaf_height, leaf_index);
    if (!node) return std::nullopt;
    const ByteSpan auth = sig.subspan(wotsc::SIGNATURE_SIZE);
    const unsigned leaf_depth = HEIGHT - leaf_height;
    for (unsigned level = 0; level < leaf_depth; ++level) {
        const std::uint64_t ancestor = Shr(leaf_index, level);
        const hash::ADRS parent = hash::FxmssTree(static_cast<std::uint8_t>(leaf_height + level + 1), ancestor >> 1);
        const ByteSpan sib = auth.subspan(level * N, N);
        if ((ancestor & 1) == 0) {
            node = c.H(parent, *node, sib);
        } else {
            node = c.H(parent, sib, *node);
        }
    }
    return node;
}

} // namespace hashsig::fxmss
