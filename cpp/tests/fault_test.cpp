// Checks the fault countermeasures of BIP "Computation Faults": a single
// faulty hash anywhere in the computation of a signed value stops the
// signature.

#include "test.h"

#include <hashsig/hash.h>
#include <hashsig/key.h>

#include <atomic>

using namespace hashsig;
using namespace hashsig::shrincs;

namespace {

// ADRS byte offsets: height/layer (0), index/tree (1..8), type (9), word1
// (10..13), word2 (14..17), word3 (18..21).
constexpr std::size_t ADRS_LAYER = 0;
constexpr std::size_t ADRS_TYPE = 9;

std::uint32_t Word(ByteSpan a, std::size_t w)
{
    const std::size_t o = 10 + 4 * w;
    return (std::uint32_t{a[o]} << 24) | (std::uint32_t{a[o + 1]} << 16) | (std::uint32_t{a[o + 2]} << 8) |
           std::uint32_t{a[o + 3]};
}

using Match = bool (*)(ByteSpan a);

std::atomic<Match> g_match{nullptr};
std::atomic<bool> g_fired{false};

void Inject(ByteSpan a, hash::Node& out)
{
    const Match m = g_match.load();
    if (a.size() != hash::ADRS_SIZE || !m || !m(a)) return;
    bool expected = false;
    if (g_fired.compare_exchange_strong(expected, true)) out[0] ^= 0x01;
}

// InjectFault flips one bit of the output of the first hash evaluation whose
// address matches, for the lifetime of the object.
class InjectFault
{
public:
    explicit InjectFault(Match m)
    {
        g_fired = false;
        g_match = m;
        hash::SetFaultInjector(&Inject);
    }
    ~InjectFault()
    {
        hash::SetFaultInjector(nullptr);
        g_match = nullptr;
    }
    bool fired() const { return g_fired.load(); }
};

void ExpectFault(const InjectFault& inj, const Result<Bytes>& sig)
{
    CHECK(inj.fired());
    REQUIRE(!sig.ok());
    CHECK(sig.error() == Error::FaultDetected);
}

Seed TestSeed(std::uint8_t b)
{
    Seed s;
    for (std::size_t i = 0; i < s.size(); ++i) s[i] = static_cast<std::uint8_t>(b + i);
    return s;
}

const Bytes MSG = {'m', 'e', 's', 's', 'a', 'g', 'e'};

class MemIO final : public state::StateIO
{
public:
    Result<Bytes> Read() override
    {
        if (!data) return Error::NotFound;
        return *data;
    }
    Status Write(ByteSpan b) override
    {
        data = Bytes(b.begin(), b.end());
        return Ok();
    }
    std::optional<Bytes> data;
};

} // namespace

// Without the countermeasure, a fault inside a sibling subtree yields a
// signature that verifies, while the next layer's one-time key has signed a
// wrong root.
TEST(stateless_faults_detected)
{
    auto kp = Keygen(TestSeed(20), Structure::Unbalanced(1));
    REQUIRE(kp.ok());
    const struct {
        const char* name;
        Match match;
    } cases[] = {
        {"fors leaf", [](ByteSpan a) { return a[ADRS_TYPE] == SL_FORS_TREE && Word(a, 1) == 0; }},
        {"fors internal node", [](ByteSpan a) { return a[ADRS_TYPE] == SL_FORS_TREE && Word(a, 1) == 7; }},
        {"fors roots", [](ByteSpan a) { return a[ADRS_TYPE] == SL_FORS_ROOTS; }},
        {"layer-0 wots chain", [](ByteSpan a) { return a[ADRS_TYPE] == SL_WOTS_TW_HASH && a[ADRS_LAYER] == 0; }},
        {"layer-0 leaf", [](ByteSpan a) { return a[ADRS_TYPE] == SL_WOTS_TW_PK && a[ADRS_LAYER] == 0; }},
        {"layer-1 internal node", [](ByteSpan a) { return a[ADRS_TYPE] == SL_XMSS_TREE && a[ADRS_LAYER] == 1; }},
        {"layer-3 leaf", [](ByteSpan a) { return a[ADRS_TYPE] == SL_WOTS_TW_PK && a[ADRS_LAYER] == 3; }},
        {"top-layer leaf", [](ByteSpan a) { return a[ADRS_TYPE] == SL_WOTS_TW_PK && a[ADRS_LAYER] == 4; }},
        {"wots secret", [](ByteSpan a) { return a[ADRS_TYPE] == SL_WOTS_TW_PRF && a[ADRS_LAYER] == 2; }},
    };
    for (const auto& c : cases) {
        test::ContextGuard ctx(c.name);
        InjectFault inj(c.match);
        ExpectFault(inj, Sign(MSG, {}, kp.value().sk, std::nullopt, std::nullopt));
    }
    // Without a fault the same call signs, and the signature verifies.
    auto sig = Sign(MSG, {}, kp.value().sk, std::nullopt, std::nullopt);
    REQUIRE(sig.ok());
    CHECK(Verify(MSG, sig.value(), {}, kp.value().pk));
}

// A stateful signature is verified against the cached roots before it is
// returned, so a fault in the digest, the WOTS+C chains or the
// authentication path stops it.
TEST(stateful_faults_detected)
{
    auto kp = Keygen(TestSeed(21), Structure::Unbalanced(3));
    REQUIRE(kp.ok());
    const struct {
        const char* name;
        Match match;
    } cases[] = {
        {"wots+c chain", [](ByteSpan a) { return a[ADRS_TYPE] == SF_WOTS_C_HASH; }},
        {"wots+c secret", [](ByteSpan a) { return a[ADRS_TYPE] == SF_WOTS_C_PRF; }},
        {"auth-path leaf", [](ByteSpan a) { return a[ADRS_TYPE] == SF_WOTS_C_PK; }},
    };
    for (const auto& c : cases) {
        test::ContextGuard ctx(c.name);
        InjectFault inj(c.match);
        ExpectFault(inj, Sign(MSG, {}, kp.value().sk, 1, std::nullopt));
    }
}

// StatefulKey passes the error through and does not sign; the counter it
// persisted before signing stays consumed.
TEST(stateful_key_fault_consumes_counter)
{
    auto io = std::make_shared<MemIO>();
    auto k = StatefulKey::Create(TestSeed(22), Structure::Unbalanced(2), io);
    REQUIRE(k.ok());
    {
        InjectFault inj([](ByteSpan a) { return a[ADRS_TYPE] == SF_WOTS_C_HASH; });
        ExpectFault(inj, k.value()->Sign(MSG, {}));
    }
    auto ctr = k.value()->Counter();
    REQUIRE(ctr.ok());
    CHECK(ctr.value().counter == 1);
}
