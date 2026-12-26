//go:build unix

package filestate

import (
	"os"
	"path/filepath"
)

// commitFile atomically moves tmp into place at path and fsyncs the
// parent directory so the rename is durable. Any error (including
// EINVAL and EBADF) fails the write, rather than leaving the rename's
// durability unknown.
func commitFile(tmp, path string) error {
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

const commitSupported = true
