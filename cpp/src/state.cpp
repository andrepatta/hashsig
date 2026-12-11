// UNAUDITED research-grade cryptography. See hashsig/state.h.

#include <hashsig/state.h>

#include <array>

namespace hashsig::state {
namespace {

constexpr std::array<std::uint32_t, 256> MakeCrcTable()
{
    std::array<std::uint32_t, 256> t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
        std::uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        t[i] = c;
    }
    return t;
}

constexpr auto CRC_TABLE = MakeCrcTable();

} // namespace

std::uint32_t Crc32(ByteSpan data)
{
    std::uint32_t c = 0xFFFFFFFFu;
    for (std::uint8_t b : data) c = CRC_TABLE[(c ^ b) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

Bytes AppendCRC(ByteSpan body)
{
    Bytes out(body.begin(), body.end());
    const std::uint32_t crc = Crc32(body);
    for (int i = 3; i >= 0; --i) out.push_back(static_cast<std::uint8_t>(crc >> (8 * i)));
    return out;
}

Result<Bytes> StripAndVerifyCRC(ByteSpan data)
{
    if (data.size() < CRC_LEN) return Error::StateCorrupted;
    const ByteSpan body = data.first(data.size() - CRC_LEN);
    std::uint32_t want = 0;
    for (std::uint8_t b : data.last(CRC_LEN)) want = (want << 8) | b;
    if (Crc32(body) != want) return Error::StateCorrupted;
    return Bytes(body.begin(), body.end());
}

} // namespace hashsig::state
