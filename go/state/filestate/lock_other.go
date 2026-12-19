//go:build !unix

package filestate

import "os"

// tryLockExclusive is a stub on platforms without advisory-lock support
// in Go's stdlib (primarily Windows and plan9). Lock fails with
// ErrUnsupportedPlatform there; a silent no-op would defeat the point of
// the lock.
func tryLockExclusive(_ *os.File) error {
	return ErrUnsupportedPlatform
}
