//go:build !unix

package advisorylock

import "os"

// tryLockExclusive is a stub on platforms without advisory-lock
// support in Go's stdlib (primarily Windows and plan9). Callers get
// ErrUnsupportedPlatform so they can detect lack-of-support cleanly;
// the alternative — silently no-op — would defeat the whole point
// of the wrapper (cross-process uniqueness).
func tryLockExclusive(_ *os.File) error {
	return ErrUnsupportedPlatform
}
