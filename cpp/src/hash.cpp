// UNAUDITED research-grade cryptography. See hashsig/hash.h.

#include <hashsig/hash.h>

#include <hmac_sha256.h>

#include <atomic>
#include <cstring>

namespace hashsig::hash {
namespace {

std::atomic<bool> g_counting{false};
std::atomic<FaultInjector> g_injector{nullptr};
std::atomic<std::uint64_t> g_compressions{0};

std::uint64_t Blocks(std::size_t n) { return (n + 9 + 63) / 64; }

// CountTweak records a tweakable hash over the cached 64-byte block plus n
// further bytes.
void CountTweak(std::size_t n)
{
    if (g_counting.load(std::memory_order_relaxed)) {
        g_compressions.fetch_add(Blocks(64 + n) - 1, std::memory_order_relaxed);
    }
}

void CountPlain(std::size_t n)
{
    if (g_counting.load(std::memory_order_relaxed)) {
        g_compressions.fetch_add(Blocks(n), std::memory_order_relaxed);
    }
}

std::array<std::uint8_t, 9> LeafBytes(std::uint8_t leaf_height, std::uint64_t leaf_index)
{
    std::array<std::uint8_t, 9> b{};
    b[0] = leaf_height;
    for (std::size_t i = 0; i < 8; ++i) b[1 + i] = static_cast<std::uint8_t>(leaf_index >> (56 - 8 * i));
    return b;
}

Node Truncate(const Digest& d)
{
    Node out;
    std::memcpy(out.data(), d.data(), N);
    return out;
}

} // namespace

Ctx::Ctx(ByteSpan pk_seed)
{
    HASHSIG_REQUIRE(pk_seed.size() == N, "hash: pk_seed must be 16 bytes");
    std::memcpy(pk_seed_.data(), pk_seed.data(), N);
    std::uint8_t block[64] = {};
    std::memcpy(block, pk_seed.data(), N);
    mid_.Write(block, sizeof(block));
}

// Tweak computes sha256(pk_seed || zeros(48) || parts...)[:16].
Node Ctx::Tweak(std::initializer_list<ByteSpan> parts) const
{
    crypto::CSHA256 h = mid_;
    std::size_t n = 0;
    for (const ByteSpan& p : parts) {
        h.Write(p.data(), p.size());
        n += p.size();
    }
    CountTweak(n);
    Digest sum;
    h.Finalize(sum.data());
    Node out = Truncate(sum);
    if (const FaultInjector f = g_injector.load(std::memory_order_relaxed)) f(*parts.begin(), out);
    return out;
}

Node Ctx::F(const ADRS& adrs, ByteSpan m1) const { return Tweak({adrs, m1}); }

Node Ctx::H(const ADRS& adrs, ByteSpan left, ByteSpan right) const { return Tweak({adrs, left, right}); }

Node Ctx::TSl(const ADRS& adrs, ByteSpan ml) const { return Tweak({adrs, ml}); }

Node Ctx::TSf(const ADRS& adrs, ByteSpan ml) const { return Tweak({adrs, ml}); }

Node Ctx::Tk(const ADRS& adrs, ByteSpan mk) const { return Tweak({adrs, mk}); }

Node Ctx::HGrind(const ADRS& adrs, ByteSpan digest, std::uint16_t counter) const
{
    // zeros(8) || to_bytes(counter, 2)
    std::uint8_t tail[10] = {};
    tail[8] = static_cast<std::uint8_t>(counter >> 8);
    tail[9] = static_cast<std::uint8_t>(counter);
    return Tweak({ByteSpan(adrs).first(10), digest, tail});
}

Node Ctx::PRF(ByteSpan sk_seed, const ADRS& adrs) const { return Tweak({adrs, sk_seed}); }

Digest Sha256(std::initializer_list<ByteSpan> parts)
{
    crypto::CSHA256 h;
    std::size_t n = 0;
    for (const ByteSpan& p : parts) {
        h.Write(p.data(), p.size());
        n += p.size();
    }
    CountPlain(n);
    Digest out;
    h.Finalize(out.data());
    return out;
}

Digest HmacSha256(ByteSpan key, std::initializer_list<ByteSpan> parts)
{
    HASHSIG_REQUIRE(key.size() <= 64, "hash: hmac key longer than 64 bytes");
    // An empty span may carry a null pointer, which memcpy must not receive
    // even for zero bytes.
    static const std::uint8_t empty = 0;
    crypto::CHMAC_SHA256 m(key.empty() ? &empty : key.data(), key.size());
    std::size_t n = 0;
    for (const ByteSpan& p : parts) {
        m.Write(p.data(), p.size());
        n += p.size();
    }
    CountPlain(64 + n);
    CountPlain(64 + 32);
    Digest out;
    m.Finalize(out.data());
    return out;
}

Digest HMsgSl(ByteSpan r, ByteSpan pk_seed, ByteSpan sl_root, ByteSpan m)
{
    const Digest inner = Sha256({r, pk_seed, sl_root, m});
    const std::uint8_t zeros[4] = {};
    return Sha256({r, pk_seed, inner, zeros});
}

Digest HMsgSf(ByteSpan r, ByteSpan pk_seed, ByteSpan sf_root, std::uint8_t leaf_height, std::uint64_t leaf_index,
              ByteSpan m)
{
    const auto leaf = LeafBytes(leaf_height, leaf_index);
    const Digest inner = Sha256({r, pk_seed, sf_root, leaf, m});
    return Sha256({r, pk_seed, inner, leaf});
}

Node PRFMsgSl(ByteSpan sk_prf, ByteSpan opt_rand, ByteSpan m)
{
    return Truncate(HmacSha256(sk_prf, {opt_rand, m}));
}

Node PRFMsgSf(ByteSpan sk_prf, ByteSpan pk_seed, std::uint8_t leaf_height, std::uint64_t leaf_index, ByteSpan m)
{
    HASHSIG_REQUIRE(sk_prf.size() == N, "hash: sk_prf must be 16 bytes");
    std::array<std::uint8_t, 64> key;
    std::memcpy(key.data(), sk_prf.data(), N);
    std::memset(key.data() + N, 0xFF, 64 - N);
    const auto leaf = LeafBytes(leaf_height, leaf_index);
    const Node out = Truncate(HmacSha256(key, {pk_seed, leaf, m}));
    MemoryCleanse(key.data(), key.size());
    return out;
}

const char* Sha256Implementation() { return crypto::SHA256Implementation(); }

void SetFaultInjector(FaultInjector f) { g_injector.store(f); }

void StartCounting()
{
    g_compressions.store(0);
    g_counting.store(true);
}

std::uint64_t StopCounting()
{
    g_counting.store(false);
    return g_compressions.load();
}

} // namespace hashsig::hash
