// UNAUDITED research-grade cryptography. See hashsig/util.h.

#include <hashsig/result.h>
#include <hashsig/util.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef HASHSIG_NO_THREADS
#include <thread>
#endif

namespace hashsig {

std::vector<std::uint64_t> Base2b(ByteSpan x, unsigned b, std::size_t out_len)
{
    HASHSIG_REQUIRE(b > 0 && b <= 64 && out_len > 0, "base_2b: parameters out of range");
    std::vector<std::uint64_t> out(out_len);
    std::size_t bit = 0;
    for (std::size_t i = 0; i < out_len; ++i) {
        std::uint64_t v = 0;
        for (unsigned k = 0; k < b; ++k) {
            std::uint64_t bv = 0;
            if (const std::size_t j = bit >> 3; j < x.size()) {
                bv = (x[j] >> (7 - (bit & 7))) & 1;
            }
            v = (v << 1) | bv;
            ++bit;
        }
        out[i] = v;
    }
    return out;
}

bool ConstantTimeEqual(ByteSpan a, ByteSpan b)
{
    if (a.size() != b.size()) return false;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) diff = static_cast<std::uint8_t>(diff | (a[i] ^ b[i]));
    return diff == 0;
}

void MemoryCleanse(void* p, std::size_t len)
{
    std::memset(p, 0, len);
    // Prevent the compiler from treating the memset as a dead store.
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    volatile std::uint8_t* vp = static_cast<volatile std::uint8_t*>(p);
    for (std::size_t i = 0; i < len; ++i) vp[i] = 0;
#endif
}

void ParallelFill(std::size_t n, const std::function<void(std::size_t)>& work)
{
#ifndef HASHSIG_NO_THREADS
    std::size_t workers = std::max<unsigned>(1, std::thread::hardware_concurrency());
    workers = std::min(workers, n);
    if (workers > 1) {
        std::atomic<std::size_t> next{0};
        auto run = [&] {
            for (std::size_t i; (i = next.fetch_add(1, std::memory_order_relaxed)) < n;) work(i);
        };
        std::vector<std::thread> threads;
        threads.reserve(workers - 1);
        for (std::size_t w = 1; w < workers; ++w) threads.emplace_back(run);
        run();
        for (auto& t : threads) t.join();
        return;
    }
#endif
    for (std::size_t i = 0; i < n; ++i) work(i);
}

Bytes Concat(std::initializer_list<ByteSpan> parts)
{
    std::size_t len = 0;
    for (const ByteSpan& p : parts) len += p.size();
    Bytes out;
    out.reserve(len);
    for (const ByteSpan& p : parts) out.insert(out.end(), p.begin(), p.end());
    return out;
}

namespace detail {
void Fail(const char* msg)
{
    std::fprintf(stderr, "hashsig: precondition violated: %s\n", msg);
    std::abort();
}
} // namespace detail

const char* ErrorName(Error e)
{
    switch (e) {
    case Error::InvalidFxmssStructure: return "InvalidFxmssStructure";
    case Error::ContextTooLong: return "ContextTooLong";
    case Error::WotsCGrindExhausted: return "WotsCGrindExhausted";
    case Error::FaultDetected: return "FaultDetected";
    case Error::InvalidArgument: return "InvalidArgument";
    case Error::InvalidSecretKey: return "InvalidSecretKey";
    case Error::StateExists: return "StateExists";
    case Error::StateMissing: return "StateMissing";
    case Error::StateCorrupted: return "StateCorrupted";
    case Error::NotFound: return "NotFound";
    case Error::LockContended: return "LockContended";
    case Error::Unsupported: return "Unsupported";
    case Error::Io: return "Io";
    }
    return "Unknown";
}

} // namespace hashsig
