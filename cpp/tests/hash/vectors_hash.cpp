// vectors_hash — conformance test against test-vectors/hash.json.
//
// Reads the JSON KAT file via UniValue, dispatches on each case's `kind`,
// runs the C++ hash primitive, and asserts the output matches the expected
// hex byte-for-byte. Fails the whole test run on any mismatch.

#include "hashsig/hash/adrs.h"
#include "hashsig/hash/thash.h"

#include <univalue.h>

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

using hashsig::hash::ADRS;
using hashsig::hash::Params;

namespace {

std::string slurp(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        std::cerr << "cannot open " << path << "\n";
        std::exit(2);
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<unsigned char> hex_decode(std::string_view s)
{
    if (s.size() % 2 != 0) {
        std::cerr << "odd-length hex: " << s << "\n";
        std::exit(3);
    }
    std::vector<unsigned char> out;
    out.reserve(s.size() / 2);
    for (std::size_t i = 0; i < s.size(); i += 2) {
        int hi = hex_nibble(s[i]);
        int lo = hex_nibble(s[i + 1]);
        if (hi < 0 || lo < 0) {
            std::cerr << "bad hex: " << s << "\n";
            std::exit(3);
        }
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return out;
}

std::string hex_encode(const std::vector<unsigned char>& b)
{
    static const char* lut = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (auto c : b) {
        out.push_back(lut[c >> 4]);
        out.push_back(lut[c & 0x0f]);
    }
    return out;
}

ADRS adrs_from_spec(const UniValue& spec)
{
    auto raw = hex_decode(spec["bytes_hex"].get_str());
    if (raw.size() != ADRS::kCompressedSize) {
        std::cerr << "adrs bytes_hex: expected 22 bytes, got " << raw.size() << "\n";
        std::exit(4);
    }
    ADRS::Compressed arr{};
    std::memcpy(arr.data(), raw.data(), arr.size());
    return ADRS::from_bytes(arr);
}

uint64_t tree_hex_to_u64(const std::string& s)
{
    auto b = hex_decode(s);
    if (b.size() != 8) {
        std::cerr << "tree hex: expected 8 bytes, got " << b.size() << "\n";
        std::exit(5);
    }
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | b[i];
    return v;
}

int failed = 0;
int passed = 0;

void fail(const std::string& name, const std::string& want, const std::string& got)
{
    ++failed;
    std::cerr << "  FAIL " << name << "\n"
              << "    want: " << want << "\n"
              << "    got:  " << got << "\n";
}

void ok(const std::string& name)
{
    ++passed;
    std::cout << "  ok   " << name << "\n";
}

void check_eq(const std::string& name,
              const std::vector<unsigned char>& got,
              const std::string& want_hex)
{
    auto got_hex = hex_encode(got);
    if (got_hex == want_hex) ok(name);
    else fail(name, want_hex, got_hex);
}

void run_adrs_compress(const UniValue& c)
{
    ADRS a;
    a.set_layer(static_cast<uint32_t>(c["layer"].getInt<int>()));
    a.set_tree(tree_hex_to_u64(c["tree"].get_str()));
    a.set_type(static_cast<uint32_t>(c["type"].getInt<int>()));
    a.set_key_pair(static_cast<uint32_t>(c["keypair"].getInt<int>()));
    a.set_chain(static_cast<uint32_t>(c["chain"].getInt<int>()));
    a.set_hash(static_cast<uint32_t>(c["hash"].getInt<int>()));
    auto b = a.bytes();
    std::vector<unsigned char> got(b.begin(), b.end());
    check_eq(c["name"].get_str(), got, c["expected_bytes_hex"].get_str());
}

void run_f(const UniValue& c, std::size_t n)
{
    Params p{n, hex_decode(c["pk_seed_hex"].get_str())};
    auto adrs = adrs_from_spec(c["adrs"]);
    auto m1 = hex_decode(c["input_hex"].get_str());
    auto got = hashsig::hash::f(p, adrs, m1);
    check_eq(c["name"].get_str(), got, c["expected_digest_hex"].get_str());
}

void run_h(const UniValue& c, std::size_t n)
{
    Params p{n, hex_decode(c["pk_seed_hex"].get_str())};
    auto adrs = adrs_from_spec(c["adrs"]);
    auto l = hex_decode(c["left_hex"].get_str());
    auto r = hex_decode(c["right_hex"].get_str());
    auto got = hashsig::hash::h(p, adrs, l, r);
    check_eq(c["name"].get_str(), got, c["expected_digest_hex"].get_str());
}

void run_tl(const UniValue& c, std::size_t n)
{
    Params p{n, hex_decode(c["pk_seed_hex"].get_str())};
    auto adrs = adrs_from_spec(c["adrs"]);
    const UniValue& arr = c["inputs_hex"];
    std::vector<std::vector<unsigned char>> owned;
    owned.reserve(arr.size());
    for (std::size_t i = 0; i < arr.size(); ++i) {
        owned.push_back(hex_decode(arr[i].get_str()));
    }
    std::vector<std::span<const unsigned char>> views;
    views.reserve(owned.size());
    for (const auto& v : owned) views.emplace_back(v.data(), v.size());
    auto got = hashsig::hash::tl(p, adrs, views);
    check_eq(c["name"].get_str(), got, c["expected_digest_hex"].get_str());
}

void run_prf(const UniValue& c, std::size_t n)
{
    Params p{n, hex_decode(c["pk_seed_hex"].get_str())};
    auto adrs = adrs_from_spec(c["adrs"]);
    auto sk = hex_decode(c["sk_seed_hex"].get_str());
    auto got = hashsig::hash::prf(p, sk, adrs);
    check_eq(c["name"].get_str(), got, c["expected_digest_hex"].get_str());
}

void run_prfmsgr(const UniValue& c, std::size_t n)
{
    Params p{n, {}};
    auto sk_prf = hex_decode(c["sk_prf_hex"].get_str());
    auto opt    = hex_decode(c["opt_hex"].get_str());
    auto msg    = hex_decode(c["msg_hex"].get_str());
    auto counter = static_cast<uint64_t>(c["counter"].getInt<int64_t>());
    auto got = hashsig::hash::prfmsg_r(p, sk_prf, opt, msg, counter);
    check_eq(c["name"].get_str(), got, c["expected_digest_hex"].get_str());
}

void run_hmsg(const UniValue& c)
{
    auto r       = hex_decode(c["r_hex"].get_str());
    auto pk_seed = hex_decode(c["pk_seed_hex"].get_str());
    auto pk_root = hex_decode(c["pk_root_hex"].get_str());
    auto msg     = hex_decode(c["msg_hex"].get_str());
    auto got = hashsig::hash::hmsg(r, pk_seed, pk_root, msg);
    check_eq(c["name"].get_str(), got, c["expected_digest_hex"].get_str());
}

} // namespace

int main()
{
    const std::string path = std::string(HASHSIG_TEST_VECTORS_DIR) + "/hash.json";
    std::cout << "reading " << path << "\n";
    const std::string body = slurp(path);

    UniValue root;
    if (!root.read(body)) {
        std::cerr << "JSON parse failed\n";
        return 2;
    }
    if (!root.isObject()) {
        std::cerr << "top-level is not an object\n";
        return 2;
    }

    const auto n = static_cast<std::size_t>(root["n_bytes"].getInt<int>());
    const UniValue& cases = root["cases"];
    if (!cases.isArray()) {
        std::cerr << "cases is not an array\n";
        return 2;
    }

    for (std::size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        const std::string kind = c["kind"].get_str();
        if      (kind == "adrs_compress") run_adrs_compress(c);
        else if (kind == "f")             run_f(c, n);
        else if (kind == "h")             run_h(c, n);
        else if (kind == "tl")            run_tl(c, n);
        else if (kind == "prf")           run_prf(c, n);
        else if (kind == "prfmsgr")       run_prfmsgr(c, n);
        else if (kind == "hmsg")          run_hmsg(c);
        else {
            ++failed;
            std::cerr << "  FAIL " << c["name"].get_str()
                      << ": unknown kind '" << kind << "'\n";
        }
    }

    std::cout << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
