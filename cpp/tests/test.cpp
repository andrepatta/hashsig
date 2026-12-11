#include "test.h"

#include <hashsig/hash.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>

#if !defined(HASHSIG_TEST_VECTORS_DIR) || !defined(HASHSIG_BIP_VECTORS_DIR) || \
    !defined(HASHSIG_OFFICIAL_VECTORS_DIR)
#error "HASHSIG_TEST_VECTORS_DIR, HASHSIG_BIP_VECTORS_DIR and HASHSIG_OFFICIAL_VECTORS_DIR must be defined"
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

namespace {

std::string ReadFile(const std::string& path, const std::string& hint)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) AbortWith("cannot open " + path + " (" + hint + ")");
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// ParseCsv parses RFC 4180 CSV as Python's csv module writes it: CRLF or LF
// line ends, fields optionally quoted, "" for a quote inside quotes.
std::vector<std::vector<std::string>> ParseCsv(const std::string& text)
{
    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> row;
    std::string field;
    bool quoted = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char ch = text[i];
        if (quoted) {
            if (ch != '"') {
                field.push_back(ch);
            } else if (i + 1 < text.size() && text[i + 1] == '"') {
                field.push_back('"');
                ++i;
            } else {
                quoted = false;
            }
        } else if (ch == '"') {
            quoted = true;
        } else if (ch == ',') {
            row.push_back(std::move(field));
            field.clear();
        } else if (ch == '\n' || ch == '\r') {
            if (ch == '\r' && i + 1 < text.size() && text[i + 1] == '\n') ++i;
            row.push_back(std::move(field));
            field.clear();
            rows.push_back(std::move(row));
            row.clear();
        } else {
            field.push_back(ch);
        }
    }
    if (quoted) AbortWith("unterminated quoted CSV field");
    if (!field.empty() || !row.empty()) {
        row.push_back(std::move(field));
        rows.push_back(std::move(row));
    }
    return rows;
}

} // namespace

std::vector<std::string> OfficialNames()
{
    std::vector<std::string> names;
    std::error_code ec;
    const std::string suffix = ".csv.fp";
    for (const auto& entry : std::filesystem::directory_iterator(HASHSIG_BIP_VECTORS_DIR, ec)) {
        const std::string file = entry.path().filename().string();
        if (file.size() > suffix.size() && file.compare(file.size() - suffix.size(), suffix.size(), suffix) == 0) {
            names.push_back(file.substr(0, file.size() - suffix.size()));
        }
    }
    if (names.empty()) {
        AbortWith(std::string("no BIP vector fingerprints in ") + HASHSIG_BIP_VECTORS_DIR +
                  " (run `git submodule update --init`)");
    }
    std::sort(names.begin(), names.end());
    return names;
}

std::vector<std::vector<std::string>> LoadOfficial(const std::string& name, const std::vector<std::string>& header)
{
    std::string fp = ReadFile(std::string(HASHSIG_BIP_VECTORS_DIR) + "/" + name + ".csv.fp",
                              "run `git submodule update --init`");
    while (!fp.empty() && (fp.back() == '\n' || fp.back() == '\r' || fp.back() == ' ')) fp.pop_back();
    const std::string data = ReadFile(std::string(HASHSIG_OFFICIAL_VECTORS_DIR) + "/" + name + ".csv",
                                      "run `make official-vectors`");
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.data());
    const std::string digest = ToHex(hash::Sha256({ByteSpan(bytes, data.size())}));
    if (digest != fp) {
        AbortWith(name + ".csv has sha256 " + digest + ", BIP fingerprint " + fp +
                  " (run `make official-vectors`)");
    }
    auto rows = ParseCsv(data);
    if (rows.size() < 2) AbortWith(name + ".csv has no data rows");
    if (rows.front() != header) AbortWith(name + ".csv has an unexpected header row");
    for (const auto& r : rows) {
        if (r.size() != header.size()) AbortWith(name + ".csv has a row of the wrong width");
    }
    rows.erase(rows.begin());
    return rows;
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
