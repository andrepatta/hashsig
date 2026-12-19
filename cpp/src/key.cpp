// UNAUDITED research-grade cryptography. See hashsig/key.h.

#include <hashsig/key.h>

#include <cstring>
#include <limits>

#if defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
#if defined(__APPLE__)
#include <sys/random.h>
#endif
#define HASHSIG_HAVE_GETENTROPY 1
#endif

namespace hashsig::shrincs {
namespace {

constexpr std::size_t STATE_FLAGS_AT = STATE_LEN - 9;
constexpr std::size_t STATE_COUNTER_AT = STATE_LEN - 8;

Status FillRandom(std::uint8_t* out, std::size_t len)
{
#ifdef HASHSIG_HAVE_GETENTROPY
    // getentropy returns at most 256 bytes per call.
    while (len > 0) {
        const std::size_t n = len < 256 ? len : 256;
        if (::getentropy(out, n) != 0) return Error::Io;
        out += n;
        len -= n;
    }
    return Ok();
#else
    (void)out;
    (void)len;
    return Error::Unsupported;
#endif
}

Result<Bytes> SignStateless(ByteSpan msg, ByteSpan ctx, const SecretKey& sk)
{
    OptRand opt_rand;
    if (auto st = FillRandom(opt_rand.data(), opt_rand.size()); !st) return st.error();
    return shrincs::Sign(msg, ctx, sk, std::nullopt, opt_rand);
}

} // namespace

Result<Seed> GenerateSeed()
{
    Seed seed;
    if (auto st = FillRandom(seed.data(), seed.size()); !st) return st.error();
    return seed;
}

namespace detail {
CounterState Advance(std::uint64_t counter)
{
    if (counter == std::numeric_limits<std::uint64_t>::max()) return {counter, true};
    return {counter + 1, false};
}

// StateLock holds the exclusive lock of a state::LockableStateIO for the
// length of one read-then-write of the state. For any other StateIO it does
// nothing, and the caller is serialized by the StatefulKey mutex only.
class StateLock
{
public:
    explicit StateLock(state::StateIO* io) : lockable_(dynamic_cast<state::LockableStateIO*>(io))
    {
        if (lockable_ != nullptr) {
            status_ = lockable_->Lock();
            if (!status_) lockable_ = nullptr;
        }
    }
    StateLock(const StateLock&) = delete;
    StateLock& operator=(const StateLock&) = delete;
    ~StateLock() { Release(); }

    const Status& status() const { return status_; }
    void Release()
    {
        if (lockable_ != nullptr) lockable_->Unlock();
        lockable_ = nullptr;
    }

private:
    state::LockableStateIO* lockable_;
    Status status_{Ok()};
};
} // namespace detail

StatefulKey::StatefulKey(const KeyPair& kp, Structure st, std::shared_ptr<state::StateIO> io)
    : sk_(kp.sk), pk_(kp.pk), structure_(st), io_(std::move(io))
{
}

StatefulKey::~StatefulKey() { MemoryCleanse(sk_.data(), sk_.size()); }

Result<std::unique_ptr<StatefulKey>> StatefulKey::Create(ByteSpan seed, Structure st,
                                                         std::shared_ptr<state::StateIO> io)
{
    if (!io) return Error::InvalidArgument;
    auto existing = io->Read();
    if (existing) return Error::StateExists;
    if (existing.error() != Error::NotFound) return existing.error();
    auto kp = Keygen(seed, st);
    if (!kp) return kp.error();
    std::unique_ptr<StatefulKey> k(new StatefulKey(kp.value(), st, std::move(io)));
    MemoryCleanse(kp.value().sk.data(), SECRET_KEY_SIZE);
    // Check again and write under the state lock, so that two creators of
    // one state cannot both start at counter 0.
    detail::StateLock state_lock(k->io_.get());
    if (!state_lock.status()) return state_lock.status().error();
    auto recheck = k->io_->Read();
    if (recheck) return Error::StateExists;
    if (recheck.error() != Error::NotFound) return recheck.error();
    if (auto w = k->WriteState(0, 0); !w) return w.error();
    return k;
}

Result<std::unique_ptr<StatefulKey>> StatefulKey::Open(ByteSpan seed, std::shared_ptr<state::StateIO> io)
{
    if (!io) return Error::InvalidArgument;
    auto body = io->Read();
    if (!body) return body.error() == Error::NotFound ? Error::StateMissing : body.error();
    const Bytes& b = body.value();
    if (b.size() != STATE_LEN || b[0] != STATE_VERSION) return Error::StateCorrupted;
    const Structure st{b[1], b[2]};
    auto kp = Keygen(seed, st);
    if (!kp) return kp.error();
    if (!ConstantTimeEqual(ByteSpan(b).subspan(3, PUBLIC_KEY_SIZE), kp.value().pk)) {
        MemoryCleanse(kp.value().sk.data(), SECRET_KEY_SIZE);
        return Error::StateCorrupted;
    }
    std::unique_ptr<StatefulKey> k(new StatefulKey(kp.value(), st, std::move(io)));
    MemoryCleanse(kp.value().sk.data(), SECRET_KEY_SIZE);
    return k;
}

Result<CounterState> StatefulKey::Counter()
{
    std::lock_guard<std::mutex> lock(mu_);
    return ReadState();
}

Result<CounterState> StatefulKey::ReadState()
{
    auto body = io_->Read();
    if (!body) {
        const Error e = body.error();
        if (e == Error::NotFound || e == Error::StateCorrupted) return Error::StateCorrupted;
        return e;
    }
    const Bytes& b = body.value();
    if (b.size() != STATE_LEN || b[0] != STATE_VERSION || b[1] != structure_.shape || b[2] != structure_.depth ||
        std::memcmp(b.data() + 3, pk_.data(), PUBLIC_KEY_SIZE) != 0 ||
        (b[STATE_FLAGS_AT] & ~STATE_FLAG_EXHAUSTED) != 0) {
        return Error::StateCorrupted;
    }
    std::uint64_t counter = 0;
    for (std::size_t i = 0; i < 8; ++i) counter = (counter << 8) | b[STATE_COUNTER_AT + i];
    return CounterState{counter, (b[STATE_FLAGS_AT] & STATE_FLAG_EXHAUSTED) != 0};
}

Status StatefulKey::WriteState(std::uint64_t counter, std::uint8_t flags)
{
    Bytes body;
    body.reserve(STATE_LEN);
    body.push_back(STATE_VERSION);
    body.push_back(structure_.shape);
    body.push_back(structure_.depth);
    body.insert(body.end(), pk_.begin(), pk_.end());
    body.push_back(flags);
    for (int i = 7; i >= 0; --i) body.push_back(static_cast<std::uint8_t>(counter >> (8 * i)));
    return io_->Write(body);
}

Result<Bytes> StatefulKey::Sign(ByteSpan msg, ByteSpan ctx)
{
    if (ctx.size() > MAX_CONTEXT_LEN) return Error::ContextTooLong;
    std::lock_guard<std::mutex> lock(mu_);

    // Read, advance and store under the state lock: no other holder of the
    // state, in this process or another, can read the same counter.
    detail::StateLock state_lock(io_.get());
    if (!state_lock.status()) return state_lock.status().error();
    auto cur = ReadState();
    if (!cur) return cur.error();
    const CounterState s = cur.value();
    if (!s.exhausted && SfLeafSelect(structure_, s.counter)) {
        // Store, then sign.
        const CounterState next = detail::Advance(s.counter);
        if (auto w = WriteState(next.counter, next.exhausted ? STATE_FLAG_EXHAUSTED : 0); !w) return w.error();
        // The counter is consumed for good; signing needs no lock.
        state_lock.Release();
        return shrincs::Sign(msg, ctx, sk_, s.counter, std::nullopt);
    }
    state_lock.Release();
    return SignStateless(msg, ctx, sk_);
}

Result<std::unique_ptr<RestoredKey>> RestoredKey::Restore(ByteSpan seed, Structure st)
{
    auto kp = Keygen(seed, st);
    if (!kp) return kp.error();
    std::unique_ptr<RestoredKey> k(new RestoredKey(kp.value()));
    MemoryCleanse(kp.value().sk.data(), SECRET_KEY_SIZE);
    return k;
}

RestoredKey::~RestoredKey() { MemoryCleanse(sk_.data(), sk_.size()); }

Result<Bytes> RestoredKey::Sign(ByteSpan msg, ByteSpan ctx) const { return SignStateless(msg, ctx, sk_); }

} // namespace hashsig::shrincs
