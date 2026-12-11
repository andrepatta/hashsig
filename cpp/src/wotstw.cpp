// UNAUDITED research-grade cryptography. See hashsig/wotstw.h.

#include <hashsig/wotstw.h>

#include <cstring>

namespace hashsig::wotstw {
namespace {

constexpr std::uint32_t CHAIN_MAX = (1u << WOTS_TW_CHAIN_BITS) - 1;

hash::Node Secret(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree, std::uint32_t keypair,
                  std::uint32_t chain)
{
    return c.PRF(sk_seed, hash::WotsTwPrf(layer, tree, keypair, chain));
}

} // namespace

hash::Node ChainIter(const hash::Ctx& c, hash::Node node, std::uint32_t start, std::uint32_t stop, std::uint8_t layer,
                     std::uint64_t tree, std::uint32_t keypair, std::uint32_t chain)
{
    HASHSIG_REQUIRE(start <= stop && stop <= CHAIN_MAX, "wotstw: chain bounds out of range");
    for (std::uint32_t j = start; j < stop; ++j) {
        node = c.F(hash::WotsTwHash(layer, tree, keypair, chain, j), node);
    }
    return node;
}

Indexes MessageToIndexes(ByteSpan msg)
{
    HASHSIG_REQUIRE(msg.size() == N, "wotstw: message must be 16 bytes");
    const auto digits = Base2b(msg, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1);
    Indexes out{};
    std::size_t sum = 0;
    for (std::size_t i = 0; i < WOTS_TW_CHAIN_COUNT1; ++i) {
        out[i] = static_cast<std::uint32_t>(digits[i]);
        sum += digits[i];
    }
    const std::size_t checksum = WOTS_TW_CHECKSUM_MAX - sum;
    for (std::size_t i = 0; i < WOTS_TW_CHAIN_COUNT2; ++i) {
        out[WOTS_TW_CHAIN_COUNT - 1 - i] = static_cast<std::uint32_t>(checksum >> (WOTS_TW_CHAIN_BITS * i)) & CHAIN_MAX;
    }
    return out;
}

hash::Node PubkeyGen(const hash::Ctx& c, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
                     std::uint32_t keypair)
{
    std::array<std::uint8_t, SIGNATURE_SIZE> tips;
    for (std::uint32_t i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        const hash::Node sk = Secret(c, sk_seed, layer, tree, keypair, i);
        const hash::Node tip = ChainIter(c, sk, 0, CHAIN_MAX, layer, tree, keypair, i);
        std::memcpy(tips.data() + i * N, tip.data(), N);
    }
    return c.TSl(hash::WotsTwPk(layer, tree, keypair), tips);
}

Bytes Sign(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint8_t layer, std::uint64_t tree,
           std::uint32_t keypair)
{
    const Indexes idx = MessageToIndexes(msg);
    Bytes sig(SIGNATURE_SIZE);
    for (std::uint32_t i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        const hash::Node sk = Secret(c, sk_seed, layer, tree, keypair, i);
        const hash::Node v = ChainIter(c, sk, 0, idx[i], layer, tree, keypair, i);
        std::memcpy(sig.data() + i * N, v.data(), N);
    }
    return sig;
}

hash::Node PubkeyFromSig(const hash::Ctx& c, ByteSpan sig, ByteSpan msg, std::uint8_t layer, std::uint64_t tree,
                         std::uint32_t keypair)
{
    HASHSIG_REQUIRE(sig.size() == SIGNATURE_SIZE, "wotstw: signature has wrong length");
    const Indexes idx = MessageToIndexes(msg);
    std::array<std::uint8_t, SIGNATURE_SIZE> tips;
    for (std::uint32_t i = 0; i < WOTS_TW_CHAIN_COUNT; ++i) {
        hash::Node node;
        std::memcpy(node.data(), sig.data() + i * N, N);
        const hash::Node tip = ChainIter(c, node, idx[i], CHAIN_MAX, layer, tree, keypair, i);
        std::memcpy(tips.data() + i * N, tip.data(), N);
    }
    return c.TSl(hash::WotsTwPk(layer, tree, keypair), tips);
}

} // namespace hashsig::wotstw
