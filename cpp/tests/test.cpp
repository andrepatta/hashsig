#include "test.h"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>

#ifndef HASHSIG_TEST_VECTORS_DIR
#error "HASHSIG_TEST_VECTORS_DIR must be defined"
#endif

namespace hashsig::test {
namespace {

int g_failures = 0;
std::string g_context;

int HexDigit(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

[[noreturn]] void AbortWith(const std::string& msg)
{
    Fail(__FILE__, __LINE__, msg);
    throw Abort{};
}

} // namespace

std::vector<Case>& Registry()
{
    static std::vector<Case> cases;
    return cases;
}

void Fail(const char* file, int line, const std::string& msg)
{
    ++g_failures;
    if (g_context.empty()) {
        std::fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, msg.c_str());
    } else {
        std::fprintf(stderr, "  FAIL [%s] %s:%d: %s\n", g_context.c_str(), file, line, msg.c_str());
    }
}

void SetContext(std::string ctx) { g_context = std::move(ctx); }
const std::string& Context() { return g_context; }

Bytes Hex(const std::string& s)
{
    if (s.size() % 2 != 0) AbortWith("odd-length hex string");
    Bytes out(s.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = HexDigit(s[2 * i]);
        const int lo = HexDigit(s[2 * i + 1]);
        if (hi < 0 || lo < 0) AbortWith("bad hex string");
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

std::string ToHex(ByteSpan b)
{
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(b.size() * 2);
    for (std::uint8_t v : b) {
        out.push_back(digits[v >> 4]);
        out.push_back(digits[v & 15]);
    }
    return out;
}

std::vector<UniValue> LoadCases(const std::string& name)
{
    const std::string path = std::string(HASHSIG_TEST_VECTORS_DIR) + "/" + name + ".json";
    std::ifstream f(path, std::ios::binary);
    if (!f) AbortWith("cannot open " + path);
    const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    UniValue doc;
    if (!doc.read(text)) AbortWith("cannot parse " + path);
    const UniValue& cases = doc.find_value("cases");
    if (!cases.isArray() || cases.empty()) AbortWith(path + " has no cases");
    return cases.getValues();
}

const UniValue& Field(const UniValue& c, const std::string& key)
{
    const UniValue& v = c.find_value(key);
    if (v.isNull() && !c.exists(key)) AbortWith("missing field " + key);
    return v;
}

std::string Str(const UniValue& c, const std::string& key)
{
    const UniValue& v = Field(c, key);
    if (!v.isStr()) AbortWith("field " + key + " is not a string");
    return v.get_str();
}

Bytes HexField(const UniValue& c, const std::string& key) { return Hex(Str(c, key)); }

std::optional<Bytes> OptHexField(const UniValue& c, const std::string& key)
{
    if (Field(c, key).isNull()) return std::nullopt;
    return HexField(c, key);
}

std::uint64_t U64(const UniValue& c, const std::string& key)
{
    const UniValue& v = Field(c, key);
    if (!v.isNum()) AbortWith("field " + key + " is not a number");
    return v.getInt<std::uint64_t>();
}

std::optional<std::uint64_t> OptU64(const UniValue& c, const std::string& key)
{
    if (Field(c, key).isNull()) return std::nullopt;
    return U64(c, key);
}

std::vector<std::uint64_t> U64Array(const UniValue& v)
{
    if (!v.isArray()) AbortWith("expected an array");
    std::vector<std::uint64_t> out;
    for (const UniValue& e : v.getValues()) out.push_back(e.getInt<std::uint64_t>());
    return out;
}

} // namespace hashsig::test

int main(int argc, char** argv)
{
    using namespace hashsig::test;
    const char* filter = argc > 1 ? argv[1] : nullptr;
    int run = 0;
    int failed_cases = 0;
    for (const Case& c : Registry()) {
        if (filter && !std::strstr(c.name, filter)) continue;
        ++run;
        const int before = g_failures;
        std::fprintf(stderr, "RUN  %s\n", c.name);
        try {
            c.fn();
        } catch (const Abort&) {
        } catch (const std::exception& e) {
            Fail(__FILE__, __LINE__, std::string("exception: ") + e.what());
        }
        SetContext("");
        if (g_failures != before) {
            ++failed_cases;
            std::fprintf(stderr, "FAIL %s\n", c.name);
        } else {
            std::fprintf(stderr, "OK   %s\n", c.name);
        }
    }
    std::fprintf(stderr, "%d test(s), %d failed\n", run, failed_cases);
    if (run == 0) return 1;
    return failed_cases == 0 ? 0 : 1;
}
