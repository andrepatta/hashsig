//go:build !unix && !windows

package filestate

import "os"

// commitFile fails closed on platforms without directory fsync or
// MoveFileExW support (plan9, js/wasm, wasip1, etc.). Silently skipping
// the directory sync would defeat the store-then-sign durability
// guarantee, so callers receive ErrUnsupportedPlatform.
func commitFile(tmp, _ string) error {
	os.Remove(tmp)
	return ErrUnsupportedPlatform
}

const commitSupported = false
