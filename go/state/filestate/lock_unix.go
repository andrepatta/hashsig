//go:build unix

package filestate

import (
	"errors"
	"os"
	"syscall"
)

// tryLockExclusive takes an exclusive non-blocking advisory lock on f
// via syscall.Flock. Returns ErrLockContended when another holder
// already owns the lock.
func tryLockExclusive(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		// Linux and the BSDs report a held lock as EWOULDBLOCK, macOS as
		// EAGAIN (the same value on most systems).
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return ErrLockContended
		}
		return err
	}
}
