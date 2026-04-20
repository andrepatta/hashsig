// Package advisorylock wraps a state.StateIO with a filesystem
// advisory lock so two processes on the same host cannot open the
// same (seed, deviceID) state concurrently. The in-process device
// registry that SHRIMPS/SHRINCS ship catches same-process duplicates;
// this wrapper extends that check across processes by taking an
// exclusive advisory lock on a caller-chosen lock path at Open time
// and holding it until Close.
//
// The lock path is distinct from the state-file path on purpose:
// FileStateIO writes state via write-to-tmp + rename, which
// invalidates any lock taken on the state file itself. A separate
// `<state-path>.lock` file persists across renames.
//
// UNAUDITED research-grade cryptography. See package state for the
// underlying interface contract.
package advisorylock

import (
	"errors"
	"fmt"
	"os"

	"github.com/andrepatta/hashsig/go/state"
)

// ErrLockContended is returned by Open when another holder already
// owns an exclusive lock on lockPath.
var ErrLockContended = errors.New("advisorylock: lock is already held")

// ErrUnsupportedPlatform is returned by Open on platforms where
// advisory file locking is not wired up (currently anything that
// is not the Go `unix` build-constraint group).
var ErrUnsupportedPlatform = errors.New("advisorylock: platform has no advisory lock support")

// AdvisoryLockIO is a state.StateIO that funnels reads and writes
// through `Inner` while holding an exclusive advisory lock on the
// caller-supplied lock file. The zero value is unusable; construct
// via Open.
type AdvisoryLockIO struct {
	inner    state.StateIO
	lockFile *os.File
	closed   bool
}

// Open acquires an exclusive non-blocking advisory lock on lockPath
// (creating the file if needed with 0600 perms), then returns a
// state.StateIO that delegates Read/Write to inner.
//
// Returns ErrLockContended when another holder already owns the lock
// (non-blocking semantics — Open does NOT queue behind an existing
// holder). Returns ErrUnsupportedPlatform on platforms without flock
// support. Any other error from the filesystem (e.g. permission
// denied on the parent directory) is returned verbatim.
//
// Callers MUST call Close on the returned AdvisoryLockIO to release
// the lock. A process crash releases it automatically (the kernel
// drops the fd), but a forgotten Close leaks the lock until process
// exit.
func Open(inner state.StateIO, lockPath string) (*AdvisoryLockIO, error) {
	if inner == nil {
		return nil, errors.New("advisorylock: inner StateIO must not be nil")
	}
	if lockPath == "" {
		return nil, errors.New("advisorylock: lockPath must not be empty")
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("advisorylock: open %q: %w", lockPath, err)
	}
	if err := tryLockExclusive(f); err != nil {
		f.Close()
		return nil, err
	}
	return &AdvisoryLockIO{inner: inner, lockFile: f}, nil
}

// Read forwards to the wrapped StateIO.
func (a *AdvisoryLockIO) Read() ([]byte, error) {
	if a == nil || a.closed {
		return nil, errors.New("advisorylock: Read on closed handle")
	}
	return a.inner.Read()
}

// Write forwards to the wrapped StateIO.
func (a *AdvisoryLockIO) Write(data []byte) error {
	if a == nil || a.closed {
		return errors.New("advisorylock: Write on closed handle")
	}
	return a.inner.Write(data)
}

// Close releases the lock by closing the held fd. Idempotent; a
// second Close returns nil. After Close, Read and Write fail.
func (a *AdvisoryLockIO) Close() error {
	if a == nil || a.closed {
		return nil
	}
	a.closed = true
	// Closing the fd releases the advisory lock on every supported
	// platform (flock on unix, LockFileEx on windows when wired up).
	// No need to explicitly unlock first.
	return a.lockFile.Close()
}
