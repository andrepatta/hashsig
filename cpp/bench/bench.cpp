// hashsig benchmarks: key generation, stateless and stateful signing, and
// verification, matching the Go benchmarks in go/shrincs/bench_test.go.
//
// Usage: hashsig_bench [min-seconds-per-benchmark]

#include <hashsig/hash.h>
#include <hashsig/shrincs.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>

using namespace hashsig;
using namespace hashsig::shrincs;

namespace {

double g_min_seconds = 1.0;

void Run(const char* name, const std::function<void()>& op)
{
    using clock = std::chrono::steady_clock;
    op(); // warm up
    hash::StartCounting();
    op();
    const std::uint64_t compressions = hash::StopCounting();
    std::uint64_t iters = 0;
    const auto start = clock::now();
    double elapsed = 0;
    do {
        op();
        ++iters;
        elapsed = std::chrono::duration<double>(clock::now() - start).count();
    } while (elapsed < g_min_seconds);
    const double per_op = elapsed / static_cast<double>(iters);
    std::printf("%-28s %8llu iters %12.3f ms/op %12llu compressions/op\n", name,
                static_cast<unsigned long long>(iters), per_op * 1e3, static_cast<unsigned long long>(compressions));
}

void Check(bool ok, const char* what)
{
    if (!ok) {
        std::fprintf(stderr, "benchmark setup failed: %s\n", what);
        std::exit(1);
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1) g_min_seconds = std::atof(argv[1]);
    std::printf("SHA-256 implementation: %s\n", hash::Sha256Implementation());
    const Seed seed{};
    const Bytes msg(32);

    Run("KeygenUXMSS255", [&] { Check(Keygen(seed, Structure::Unbalanced(255)).ok(), "keygen"); });

    auto u1 = Keygen(seed, Structure::Unbalanced(1));
    Check(u1.ok(), "keygen UXMSS 1");
    Run("SignStateless", [&] { Check(Sign(msg, {}, u1.value().sk, std::nullopt, std::nullopt).ok(), "sign"); });

    auto u255 = Keygen(seed, Structure::Unbalanced(255));
    Check(u255.ok(), "keygen UXMSS 255");
    Run("SignStatefulUXMSS255", [&] { Check(Sign(msg, {}, u255.value().sk, 3, std::nullopt).ok(), "sign"); });

    auto sl = Sign(msg, {}, u1.value().sk, std::nullopt, std::nullopt);
    Check(sl.ok(), "stateless signature");
    Run("VerifyStateless", [&] { Check(Verify(msg, sl.value(), {}, u1.value().pk), "verify"); });

    auto sf = Sign(msg, {}, u255.value().sk, 254, std::nullopt);
    Check(sf.ok(), "stateful signature");
    Run("VerifyStatefulMaxDepth", [&] { Check(Verify(msg, sf.value(), {}, u255.value().pk), "verify"); });
    return 0;
}
