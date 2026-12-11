// UNAUDITED research-grade cryptography. See hashsig/wotsc.h.

#include <hashsig/wotsc.h>

#include <cstring>

namespace hashsig::wotsc {
namespace {

constexpr std::uint32_t CHAIN_MAX = (1u << WOTS_C_CHAIN_BITS) - 1;

hash::Node Secret(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t height, std::uint64_t index,
                  std::uint8_t tree_shape, std::uint8_t tree_depth, std::uint32_t chain)
{
    return c.PRF(sk_seed, hash::WotsCPrf(height, index, tree_shape, tree_depth, chain));
}

} // namespace

hash::Node ChainIter(const hash::Ctx& c, hash::Node node, std::uint32_t start, std::uint32_t stop, std::uint8_t height,
                     std::uint64_t index, std::uint32_t chain)
{
    HASHSIG_REQUIRE(start <= stop && stop <= CHAIN_MAX, "wotsc: chain bounds out of range");
    for (std::uint32_t j = start; j < stop; ++j) {
        node = c.F(hash::WotsCHash(height, index, chain, j), node);
    }
    return node;
}

std::optional<Indexes> MapDigest(const hash::Ctx& c, ByteSpan digest, std::uint8_t height, std::uint64_t index,
                                 std::uint16_t counter)
{
    HASHSIG_REQUIRE(digest.size() == 32, "wotsc: digest must be 32 bytes");
    const hash::Node h = c.HGrind(hash::WotsCGrind(height, index), digest, counter);
    const auto digits = Base2b(h, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT);
    Indexes out{};
    std::size_t sum = 0;
    for (std::size_t i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        out[i] = static_cast<std::uint32_t>(digits[i]);
        sum += digits[i];
    }
    if (sum != WOTS_C_CONSTANT_SUM) return std::nullopt;
    return out;
}

Result<Grind> GrindToConstantSum(const hash::Ctx& c, ByteSpan digest, std::uint8_t height, std::uint64_t index)
{
    for (std::uint32_t i = 0; i < (1u << 16); ++i) {
        const auto counter = static_cast<std::uint16_t>(i);
        if (auto idx = MapDigest(c, digest, height, index, counter)) return Grind{counter, *idx};
    }
    return Error::WotsCGrindExhausted;
}

hash::Node PubkeyGen(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t height, std::uint64_t index,
                     std::uint8_t tree_shape, std::uint8_t tree_depth)
{
    std::array<std::uint8_t, WOTS_C_CHAINS_SIZE> tips;
    for (std::uint32_t i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        const hash::Node sk = Secret(c, sk_seed, height, index, tree_shape, tree_depth, i);
        const hash::Node tip = ChainIter(c, sk, 0, CHAIN_MAX, height, index, i);
        std::memcpy(tips.data() + i * N, tip.data(), N);
    }
    return c.TSf(hash::WotsCPk(height, index), tips);
}

Result<Bytes> Sign(const hash::Ctx& c, ByteSpan digest, ByteSpan sk_seed, std::uint8_t height, std::uint64_t index,
                   std::uint8_t tree_shape, std::uint8_t tree_depth)
{
    auto grind = GrindToConstantSum(c, digest, height, index);
    if (!grind) return grind.error();
    const Grind& g = grind.value();
    Bytes sig(SIGNATURE_SIZE);
    sig[0] = static_cast<std::uint8_t>(g.counter >> 8);
    sig[1] = static_cast<std::uint8_t>(g.counter);
    for (std::uint32_t i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        const hash::Node sk = Secret(c, sk_seed, height, index, tree_shape, tree_depth, i);
        const hash::Node v = ChainIter(c, sk, 0, g.indexes[i], height, index, i);
        std::memcpy(sig.data() + 2 + i * N, v.data(), N);
    }
    return sig;
}

std::optional<hash::Node> PubkeyFromSig(const hash::Ctx& c, ByteSpan sig, ByteSpan digest, std::uint8_t height,
                                        std::uint64_t index)
{
    HASHSIG_REQUIRE(sig.size() == SIGNATURE_SIZE, "wotsc: signature has wrong length");
    const auto counter = static_cast<std::uint16_t>((sig[0] << 8) | sig[1]);
    const auto idx = MapDigest(c, digest, height, index, counter);
    if (!idx) return std::nullopt;
    std::array<std::uint8_t, WOTS_C_CHAINS_SIZE> tips;
    for (std::uint32_t i = 0; i < WOTS_C_CHAIN_COUNT; ++i) {
        hash::Node node;
        std::memcpy(node.data(), sig.data() + 2 + i * N, N);
        const hash::Node tip = ChainIter(c, node, (*idx)[i], CHAIN_MAX, height, index, i);
        std::memcpy(tips.data() + i * N, tip.data(), N);
    }
    return c.TSf(hash::WotsCPk(height, index), tips);
}

} // namespace hashsig::wotsc
