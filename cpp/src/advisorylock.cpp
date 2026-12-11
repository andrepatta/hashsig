// UNAUDITED research-grade cryptography. See hashsig/advisorylock.h.

#include <hashsig/advisorylock.h>

#include <cerrno>

#include <fcntl.h>
#include <unistd.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/file.h>
#define HASHSIG_HAVE_FLOCK 1
#endif

namespace hashsig::advisorylock {

Result<std::shared_ptr<AdvisoryLockIO>> AdvisoryLockIO::Open(std::shared_ptr<state::StateIO> inner,
                                                             const std::string& lock_path)
{
    if (!inner || lock_path.empty()) return Error::InvalidArgument;
#ifdef HASHSIG_HAVE_FLOCK
    const int fd = ::open(lock_path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return Error::Io;
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
        const int err = errno;
        ::close(fd);
        // Linux and the BSDs report a held lock as EWOULDBLOCK, which equals
        // EAGAIN on most systems.
        if (err == EWOULDBLOCK || err == EAGAIN) return Error::LockContended;
        return Error::Io;
    }
    return std::shared_ptr<AdvisoryLockIO>(new AdvisoryLockIO(std::move(inner), fd));
#else
    return Error::Unsupported;
#endif
}

AdvisoryLockIO::~AdvisoryLockIO() { Close(); }

Result<Bytes> AdvisoryLockIO::Read()
{
    if (fd_ < 0) return Error::InvalidArgument;
    return inner_->Read();
}

Status AdvisoryLockIO::Write(ByteSpan data)
{
    if (fd_ < 0) return Error::InvalidArgument;
    return inner_->Write(data);
}

void AdvisoryLockIO::Close()
{
    if (fd_ < 0) return;
    // Closing the descriptor releases the flock.
    ::close(fd_);
    fd_ = -1;
}

} // namespace hashsig::advisorylock
