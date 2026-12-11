// UNAUDITED research-grade cryptography. See hashsig/shrincs.h.

#include <hashsig/fxmss.h>
#include <hashsig/hash.h>
#include <hashsig/shrincs.h>
#include <hashsig/slhdsa.h>

#include <algorithm>
#include <cstring>

namespace hashsig::shrincs {
namespace {

// LeafIndexSize is ceildiv(min(leaf_depth, FXMSS_INDEX_BITS), 8).
std::size_t LeafIndexSize(std::size_t leaf_depth) { return ceildiv(std::min(leaf_depth, FXMSS_INDEX_BITS), 8); }

Bytes BoundMessage(ByteSpan ctx, ByteSpan sl_root, ByteSpan msg)
{
    const std::uint8_t prefix[2] = {0, static_cast<std::uint8_t>(ctx.size())};
    return Concat({prefix, ctx, sl_root, msg});
}

} // namespace

Status Structure::Validate() const
{
    if (shape != FXMSS_SHAPE_UNBALANCED && shape != FXMSS_SHAPE_BALANCED) return Error::InvalidFxmssStructure;
    if (depth == 0) return Error::InvalidFxmssStructure;
    if (shape == FXMSS_SHAPE_BALANCED && depth > BXMSS_MAX_DEPTH) return Error::InvalidFxmssStructure;
    return Ok();
}

Result<KeyPair> Keygen(ByteSpan seed, Structure st)
{
    if (seed.size() != SEED_SIZE) return Error::InvalidArgument;
    if (auto v = st.Validate(); !v) return v.error();
    const ByteSpan sk_seed = seed.subspan(0, 16);
    const ByteSpan pk_seed = seed.subspan(32, 16);
    const hash::Ctx c(pk_seed);
    const hash::Node sl_root = slhdsa::Root(c, sk_seed);
    const hash::Node sf_root = fxmss::Node(c, sk_seed, 0, FXMSS_HEIGHT, st.shape, st.depth);

    KeyPair kp;
    std::uint8_t* p = kp.sk.data();
    std::memcpy(p, seed.data(), SEED_SIZE);
    std::memcpy(p + 48, sl_root.data(), N);
    p[64] = st.shape;
    p[65] = st.depth;
    std::memcpy(p + 66, sf_root.data(), N);
    kp.pk = PubkeyFromSeckey(kp.sk);
    return kp;
}

PublicKey PubkeyFromSeckey(const SecretKey& sk)
{
    PublicKey pk;
    std::memcpy(pk.data(), sk.data() + 32, 32);
    std::memcpy(pk.data() + 32, sk.data() + 66, 16);
    return pk;
}

Status ValidateSecretKey(ByteSpan sk)
{
    if (sk.size() != SECRET_KEY_SIZE) return Error::InvalidSecretKey;
    auto want = Keygen(sk.first(SEED_SIZE), Structure{sk[64], sk[65]});
    if (!want) return want.error();
    const bool equal = ConstantTimeEqual(want.value().sk, sk);
    MemoryCleanse(want.value().sk.data(), SECRET_KEY_SIZE);
    if (!equal) return Error::InvalidSecretKey;
    return Ok();
}

std::optional<LeafPosition> SfLeafSelect(Structure st, std::optional<std::uint64_t> state_ctr)
{
    HASHSIG_REQUIRE(st.Validate().ok(), "shrincs: leaf selection needs a valid structure");
    if (!state_ctr) return std::nullopt;
    const std::uint64_t ctr = *state_ctr;
    const std::uint64_t d = st.depth;
    if (st.shape == FXMSS_SHAPE_UNBALANCED) {
        if (ctr == d) return LeafPosition{0, static_cast<std::uint8_t>(FXMSS_HEIGHT - d)};
        if (ctr < d) return LeafPosition{1, static_cast<std::uint8_t>(FXMSS_HEIGHT - 1 - ctr)};
    } else if (st.shape == FXMSS_SHAPE_BALANCED) {
        // At the index width, every counter selects a leaf and the leaf
        // count would overflow.
        if (d >= FXMSS_INDEX_BITS || ctr < (std::uint64_t{1} << d)) {
            return LeafPosition{ctr, static_cast<std::uint8_t>(FXMSS_HEIGHT - d)};
        }
    }
    // The counter is out of range for this tree.
    return std::nullopt;
}

Result<Bytes> Sign(ByteSpan msg, ByteSpan ctx, ByteSpan sk, std::optional<std::uint64_t> state_ctr,
                   const std::optional<OptRand>& opt_rand)
{
    if (ctx.size() > MAX_CONTEXT_LEN) return Error::ContextTooLong;
    if (sk.size() != SECRET_KEY_SIZE) return Error::InvalidArgument;
    const ByteSpan sk_seed = sk.subspan(0, 16);
    const ByteSpan sk_prf = sk.subspan(16, 16);
    const ByteSpan pk_seed = sk.subspan(32, 16);
    const ByteSpan sl_root = sk.subspan(48, 16);
    const ByteSpan sf_root = sk.subspan(66, 16);
    const Structure st{sk[64], sk[65]};
    if (auto v = st.Validate(); !v) return v.error();

    const auto leaf = SfLeafSelect(st, state_ctr);

    // Stateless signing path.
    if (!leaf) {
        // Bind the stateless signature to the stateful keypair.
        const Bytes m = Concat({sf_root, msg});
        auto sig = slhdsa::Sign(m, ctx, sk_seed, sk_prf, pk_seed, sl_root, opt_rand);
        if (!sig) return sig.error();
        const std::uint8_t indicator[1] = {static_cast<std::uint8_t>(FXMSS_HEIGHT)};
        return Concat({indicator, sig.value()});
    }

    // Stateful signing path. Bind the signature to the stateless keypair and
    // context in the same manner as the stateless component.
    const Bytes bound = BoundMessage(ctx, sl_root, msg);
    const hash::Node r = hash::PRFMsgSf(sk_prf, pk_seed, leaf->height, leaf->index, bound);
    const hash::Digest digest = hash::HMsgSf(r, pk_seed, sf_root, leaf->height, leaf->index, bound);
    const hash::Ctx c(pk_seed);
    auto fsig = fxmss::Sign(c, digest, sk_seed, leaf->index, leaf->height, st.shape, st.depth);
    if (!fsig) return fsig.error();

    const std::size_t idx_size = LeafIndexSize(FXMSS_HEIGHT - leaf->height);
    std::uint8_t idx[8];
    for (int i = 0; i < 8; ++i) idx[i] = static_cast<std::uint8_t>(leaf->index >> (56 - 8 * i));
    const std::uint8_t indicator[1] = {leaf->height};
    Bytes out = Concat({indicator, r, ByteSpan(idx).last(idx_size), fsig.value()});
    // A fault in the digest, the WOTS+C chains or the authentication path
    // yields a signature that does not verify against the cached roots.
    std::array<std::uint8_t, PUBLIC_KEY_SIZE> pk;
    std::memcpy(pk.data(), sk.data() + 32, 32);
    std::memcpy(pk.data() + 32, sk.data() + 66, 16);
    if (!Verify(msg, out, ctx, pk)) return Error::FaultDetected;
    return out;
}

bool Verify(ByteSpan msg, ByteSpan sig, ByteSpan ctx, ByteSpan pk)
{
    if (ctx.size() > MAX_CONTEXT_LEN || pk.size() != PUBLIC_KEY_SIZE || sig.empty()) return false;
    const ByteSpan pk_seed = pk.subspan(0, 16);
    const ByteSpan sl_root = pk.subspan(16, 16);
    const ByteSpan sf_root = pk.subspan(32, 16);
    const std::uint8_t indicator = sig[0];

    // Stateless verification path.
    if (indicator == FXMSS_HEIGHT) {
        // Stateless signatures must be bound to the stateful keypair.
        const Bytes m = Concat({sf_root, msg});
        return slhdsa::Verify(m, sig.subspan(1), ctx, pk_seed, sl_root);
    }

    // Stateful verification path. Every indicator below FXMSS_HEIGHT names a
    // leaf height; FXMSS_HEIGHT is 255, so no indicator lies above it.
    if (sig.size() < SHRINCS_SF_SIGNATURE_SIZE_MIN || sig.size() > SHRINCS_SF_SIGNATURE_SIZE_MAX) return false;
    const ByteSpan r = sig.subspan(1, 16);
    const std::uint8_t leaf_height = indicator;
    const std::size_t leaf_depth = FXMSS_HEIGHT - leaf_height;
    const std::size_t idx_size = LeafIndexSize(leaf_depth);
    std::uint64_t leaf_index = 0;
    for (std::uint8_t b : sig.subspan(17, idx_size)) leaf_index = (leaf_index << 8) | b;
    // At the index width or deeper, every encoded index fits.
    if (leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (std::uint64_t{1} << leaf_depth)) return false;
    const ByteSpan fsig = sig.subspan(17 + idx_size);
    // The FXMSS part must be a WOTS+C signature plus leaf_depth merkle nodes.
    if (fsig.size() != fxmss::SignatureSize(leaf_height)) return false;
    const Bytes bound = BoundMessage(ctx, sl_root, msg);
    const hash::Digest digest = hash::HMsgSf(r, pk_seed, sf_root, leaf_height, leaf_index, bound);
    const auto root = fxmss::PubkeyFromSig(hash::Ctx(pk_seed), leaf_index, leaf_height, fsig, digest);
    if (!root) return false;
    return ConstantTimeEqual(*root, sf_root);
}

} // namespace hashsig::shrincs
