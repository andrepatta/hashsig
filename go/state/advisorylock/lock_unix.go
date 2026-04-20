//go:build unix

package advisorylock

import (
	"errors"
	"os"
	"syscall"
)

// tryLockExclusive takes an exclusive non-blocking advisory lock on f
// via syscall.Flock. Returns ErrLockContended when another holder
// already owns the lock.
func tryLockExclusive(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return nil
	}
	// Linux / BSD return EWOULDBLOCK when a held non-blocking
	// lock blocks the request. macOS / some BSDs return EAGAIN
	// (same numeric value as EWOULDBLOCK on most modern kernels,
	// but the const name differs by platform). Treat both as
	// contention.
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return ErrLockContended
	}
	return err
}
