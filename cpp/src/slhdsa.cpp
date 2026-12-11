// UNAUDITED research-grade cryptography. See hashsig/slhdsa.h.

#include <hashsig/fors.h>
#include <hashsig/slhdsa.h>
#include <hashsig/xmss.h>

#include <cstring>

namespace hashsig::slhdsa {
namespace {

std::uint64_t FromBytes(ByteSpan s)
{
    std::uint64_t v = 0;
    for (std::uint8_t b : s) v = (v << 8) | b;
    return v;
}

Bytes Contextualize(ByteSpan ctx, ByteSpan msg)
{
    const std::uint8_t prefix[2] = {0, static_cast<std::uint8_t>(ctx.size())};
    return Concat({prefix, ctx, msg});
}

constexpr std::uint32_t LEAF_MASK = (1u << SPHX_XMSS_HEIGHT) - 1;

} // namespace

hash::Node Root(const hash::Ctx& c, ByteSpan sk_seed)
{
    return xmss::Node(c, sk_seed, 0, SPHX_XMSS_HEIGHT, SPHX_LAYER_COUNT - 1, 0);
}

MessageDigest DigestMessage(ByteSpan r, ByteSpan pk_seed, ByteSpan sl_root, ByteSpan msg)
{
    const hash::Digest d = hash::HMsgSl(r, pk_seed, sl_root, msg);
    const ByteSpan ds(d);
    MessageDigest out;
    std::memcpy(out.fors_digest.data(), d.data(), FORS_DIGEST_SIZE);
    out.tree_index = FromBytes(ds.subspan(FORS_DIGEST_SIZE, SPHX_DIGEST_TREE_INDEX_SIZE)) &
                     ((std::uint64_t{1} << SPHX_TREE_INDEX_BITS) - 1);
    out.leaf_index = static_cast<std::uint32_t>(
                         FromBytes(ds.subspan(FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE,
                                              SPHX_DIGEST_LEAF_INDEX_SIZE))) &
                     LEAF_MASK;
    return out;
}

Result<Bytes> HypertreeSign(const hash::Ctx& c, ByteSpan msg, ByteSpan sk_seed, std::uint64_t tree_index,
                            std::uint32_t leaf_index, ByteSpan sl_root)
{
    HASHSIG_REQUIRE(tree_index < (std::uint64_t{1} << SPHX_TREE_INDEX_BITS) && leaf_index <= LEAF_MASK,
                    "slhdsa: hypertree position out of range");
    Bytes sig;
    sig.reserve(HYPERTREE_SIGNATURE_SIZE);
    hash::Node m;
    HASHSIG_REQUIRE(msg.size() == N, "slhdsa: hypertree message must be 16 bytes");
    std::memcpy(m.data(), msg.data(), N);
    for (std::size_t j = 0; j < SPHX_LAYER_COUNT; ++j) {
        const auto layer = static_cast<std::uint8_t>(j);
        auto [layer_sig, root] = xmss::SignWithRoot(c, m, sk_seed, leaf_index, layer, tree_index);
        if (j < SPHX_LAYER_COUNT - 1) {
            const hash::Node again = xmss::Node(c, sk_seed, 0, SPHX_XMSS_HEIGHT, layer, tree_index);
            if (!ConstantTimeEqual(again, root)) return Error::FaultDetected;
        } else if (!ConstantTimeEqual(root, sl_root)) {
            return Error::FaultDetected;
        }
        sig.insert(sig.end(), layer_sig.begin(), layer_sig.end());
        m = root;
        leaf_index = static_cast<std::uint32_t>(tree_index & LEAF_MASK);
        tree_index >>= SPHX_XMSS_HEIGHT;
    }
    return sig;
}

bool HypertreeVerify(const hash::Ctx& c, ByteSpan msg, ByteSpan sig, std::uint64_t tree_index,
                     std::uint32_t leaf_index, ByteSpan sl_root)
{
    HASHSIG_REQUIRE(tree_index < (std::uint64_t{1} << SPHX_TREE_INDEX_BITS) && leaf_index <= LEAF_MASK,
                    "slhdsa: hypertree position out of range");
    if (sig.size() != HYPERTREE_SIGNATURE_SIZE) return false;
    hash::Node node;
    HASHSIG_REQUIRE(msg.size() == N, "slhdsa: hypertree message must be 16 bytes");
    std::memcpy(node.data(), msg.data(), N);
    for (std::size_t j = 0; j < SPHX_LAYER_COUNT; ++j) {
        const ByteSpan layer_sig = sig.subspan(j * xmss::SIGNATURE_SIZE, xmss::SIGNATURE_SIZE);
        node = xmss::PubkeyFromSig(c, leaf_index, layer_sig, node, static_cast<std::uint8_t>(j), tree_index);
        leaf_index = static_cast<std::uint32_t>(tree_index & LEAF_MASK);
        tree_index >>= SPHX_XMSS_HEIGHT;
    }
    return ConstantTimeEqual(node, sl_root);
}

Result<Bytes> Sign(ByteSpan msg, ByteSpan ctx, ByteSpan sk_seed, ByteSpan sk_prf, ByteSpan pk_seed, ByteSpan sl_root,
                   const std::optional<OptRand>& opt_rand)
{
    if (ctx.size() > MAX_CONTEXT_LEN) return Error::ContextTooLong;
    if (sk_seed.size() != N || sk_prf.size() != N || pk_seed.size() != N || sl_root.size() != N) {
        return Error::InvalidArgument;
    }
    const hash::Ctx c(pk_seed);
    const Bytes m = Contextualize(ctx, msg);
    const ByteSpan rand = opt_rand ? ByteSpan(*opt_rand) : pk_seed;
    const hash::Node r = hash::PRFMsgSl(sk_prf, rand, m);
    const MessageDigest md = DigestMessage(r, pk_seed, sl_root, m);
    const Bytes fors_sig = fors::Sign(c, md.fors_digest, sk_seed, 0, md.tree_index, md.leaf_index);
    const hash::Node fors_pk = fors::PubkeyFromSig(c, fors_sig, md.fors_digest, 0, md.tree_index, md.leaf_index);
    if (!ConstantTimeEqual(fors::Pubkey(c, sk_seed, 0, md.tree_index, md.leaf_index), fors_pk)) {
        return Error::FaultDetected;
    }
    auto ht_sig = HypertreeSign(c, fors_pk, sk_seed, md.tree_index, md.leaf_index, sl_root);
    if (!ht_sig) return ht_sig.error();
    Bytes out = Concat({r, fors_sig, ht_sig.value()});
    if (!Verify(msg, out, ctx, pk_seed, sl_root)) return Error::FaultDetected;
    return out;
}

bool Verify(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pk_seed, ByteSpan sl_root)
{
    if (ctx.size() > MAX_CONTEXT_LEN || sig.size() != SIGNATURE_SIZE) return false;
    if (pk_seed.size() != N || sl_root.size() != N) return false;
    const hash::Ctx c(pk_seed);
    const Bytes m = Contextualize(ctx, msg);
    const ByteSpan r = sig.first(N);
    const ByteSpan fors_sig = sig.subspan(N, fors::SIGNATURE_SIZE);
    const ByteSpan ht_sig = sig.subspan(N + fors::SIGNATURE_SIZE);
    const MessageDigest md = DigestMessage(r, pk_seed, sl_root, m);
    const hash::Node fors_pk = fors::PubkeyFromSig(c, fors_sig, md.fors_digest, 0, md.tree_index, md.leaf_index);
    return HypertreeVerify(c, fors_pk, ht_sig, md.tree_index, md.leaf_index, sl_root);
}

} // namespace hashsig::slhdsa
