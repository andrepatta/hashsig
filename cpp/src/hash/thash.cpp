#include "hashsig/hash/thash.h"

#include "sha256.h"
#include "sha512.h"

namespace hashsig::hash {

namespace {

inline std::vector<unsigned char> sha256_n(
    std::span<const unsigned char> a,
    std::span<const unsigned char> b,
    std::span<const unsigned char> c,
    std::size_t n)
{
    CSHA256 h;
    if (!a.empty()) h.Write(a.data(), a.size());
    if (!b.empty()) h.Write(b.data(), b.size());
    if (!c.empty()) h.Write(c.data(), c.size());
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    h.Finalize(digest);
    return std::vector<unsigned char>(digest, digest + n);
}

} // namespace

std::vector<unsigned char>
f(const Params& p, const ADRS& adrs, std::span<const unsigned char> m1)
{
    auto ab = adrs.bytes();
    return sha256_n(
        {p.pk_seed.data(), p.pk_seed.size()},
        {ab.data(), ab.size()},
        m1,
        p.n);
}

std::vector<unsigned char>
h(const Params& p,
  const ADRS& adrs,
  std::span<const unsigned char> m1,
  std::span<const unsigned char> m2)
{
    CSHA256 s;
    s.Write(p.pk_seed.data(), p.pk_seed.size());
    auto ab = adrs.bytes();
    s.Write(ab.data(), ab.size());
    s.Write(m1.data(), m1.size());
    s.Write(m2.data(), m2.size());
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    s.Finalize(digest);
    return std::vector<unsigned char>(digest, digest + p.n);
}

std::vector<unsigned char>
tl(const Params& p,
   const ADRS& adrs,
   std::span<const std::span<const unsigned char>> inputs)
{
    CSHA256 s;
    s.Write(p.pk_seed.data(), p.pk_seed.size());
    auto ab = adrs.bytes();
    s.Write(ab.data(), ab.size());
    for (const auto& m : inputs) {
        if (!m.empty()) s.Write(m.data(), m.size());
    }
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    s.Finalize(digest);
    return std::vector<unsigned char>(digest, digest + p.n);
}

std::vector<unsigned char>
prf(const Params& p,
    std::span<const unsigned char> sk_seed,
    const ADRS& adrs)
{
    auto ab = adrs.bytes();
    return sha256_n(
        {p.pk_seed.data(), p.pk_seed.size()},
        {ab.data(), ab.size()},
        sk_seed,
        p.n);
}

std::vector<unsigned char>
prfmsg(const Params& p,
       std::span<const unsigned char> sk_prf,
       std::span<const unsigned char> opt,
       std::span<const unsigned char> msg)
{
    return sha256_n(sk_prf, opt, msg, p.n);
}

std::vector<unsigned char>
prfmsg_r(const Params& p,
         std::span<const unsigned char> sk_prf,
         std::span<const unsigned char> opt,
         std::span<const unsigned char> msg,
         uint64_t counter)
{
    CSHA256 s;
    s.Write(sk_prf.data(), sk_prf.size());
    s.Write(opt.data(), opt.size());
    s.Write(msg.data(), msg.size());
    unsigned char ctr[8];
    ctr[0] = static_cast<unsigned char>(counter >> 56);
    ctr[1] = static_cast<unsigned char>(counter >> 48);
    ctr[2] = static_cast<unsigned char>(counter >> 40);
    ctr[3] = static_cast<unsigned char>(counter >> 32);
    ctr[4] = static_cast<unsigned char>(counter >> 24);
    ctr[5] = static_cast<unsigned char>(counter >> 16);
    ctr[6] = static_cast<unsigned char>(counter >> 8);
    ctr[7] = static_cast<unsigned char>(counter);
    s.Write(ctr, 8);
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    s.Finalize(digest);
    return std::vector<unsigned char>(digest, digest + 2 * p.n);
}

std::vector<unsigned char>
hmsg(std::span<const unsigned char> r,
     std::span<const unsigned char> pk_seed,
     std::span<const unsigned char> pk_root,
     std::span<const unsigned char> msg)
{
    CSHA512 s;
    s.Write(r.data(), r.size());
    s.Write(pk_seed.data(), pk_seed.size());
    s.Write(pk_root.data(), pk_root.size());
    s.Write(msg.data(), msg.size());
    unsigned char digest[CSHA512::OUTPUT_SIZE];
    s.Finalize(digest);
    return std::vector<unsigned char>(digest, digest + CSHA512::OUTPUT_SIZE);
}

std::vector<unsigned char> to_byte_be(uint64_t x, std::size_t length)
{
    std::vector<unsigned char> out(length, 0);
    for (std::size_t i = 0; i < length; ++i) {
        out[length - 1 - i] = static_cast<unsigned char>(x & 0xff);
        x >>= 8;
    }
    return out;
}

} // namespace hashsig::hash
