// UNAUDITED research-grade cryptography. See hashsig/filestate.h.

#include <hashsig/filestate.h>

#include <cerrno>
#include <filesystem>
#include <system_error>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace hashsig::filestate {
namespace {

Result<Bytes> ReadAll(const std::string& path)
{
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? Error::NotFound : Error::Io;
    Bytes out;
    std::uint8_t buf[4096];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return Error::Io;
        }
        if (n == 0) break;
        out.insert(out.end(), buf, buf + n);
    }
    ::close(fd);
    return out;
}

bool WriteAll(int fd, ByteSpan data)
{
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

std::string ParentDir(const std::string& path)
{
    std::filesystem::path p = std::filesystem::path(path).parent_path();
    return p.empty() ? std::string(".") : p.string();
}

} // namespace

Result<Bytes> FileStateIO::Read()
{
    if (path_.empty()) return Error::InvalidArgument;
    auto data = ReadAll(path_);
    if (!data) return data.error();
    return state::StripAndVerifyCRC(data.value());
}

Status FileStateIO::Write(ByteSpan data)
{
    if (path_.empty()) return Error::InvalidArgument;
    return WriteFile(path_, data);
}

std::shared_ptr<state::StateIO> New(std::string path) { return std::make_shared<FileStateIO>(std::move(path)); }

Status WriteFile(const std::string& path, ByteSpan body)
{
    if (path.empty()) return Error::InvalidArgument;
    const std::string dir = ParentDir(path);
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        std::filesystem::create_directories(dir, ec);
        if (ec) return Error::Io;
        std::filesystem::permissions(dir, std::filesystem::perms::owner_all, ec);
    }
    const Bytes out = state::AppendCRC(body);

    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return Error::Io;
    if (!WriteAll(fd, out) || ::fsync(fd) != 0) {
        ::close(fd);
        ::unlink(tmp.c_str());
        return Error::Io;
    }
    if (::close(fd) != 0) {
        ::unlink(tmp.c_str());
        return Error::Io;
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return Error::Io;
    }
    // The rename is durable only once the parent directory is synced. Until
    // then a crash can bring back the old body after the caller has already
    // signed with the counter it held, so a failure here is a failed write.
    const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return Error::Io;
    const int rc = ::fsync(dfd);
    ::close(dfd);
    if (rc != 0) return Error::Io;
    return Ok();
}

Result<Bytes> ReadFile(const std::string& path, std::size_t expected_body_len)
{
    auto data = ReadAll(path);
    if (!data) return data.error();
    if (data.value().size() != expected_body_len + state::CRC_LEN) return Error::StateCorrupted;
    return state::StripAndVerifyCRC(data.value());
}

} // namespace hashsig::filestate
