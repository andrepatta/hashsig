//go:build !unix && !windows

package filestate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// On platforms without directory fsync support, WriteFile and Write
// must fail closed with ErrUnsupportedPlatform and leave neither path
// nor path.tmp behind.
func TestWriteFile_UnsupportedPlatform(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := WriteFile(path, []byte{1, 2, 3}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("WriteFile: got %v, want ErrUnsupportedPlatform", err)
	}
	if err := New(path).Write([]byte{4, 5, 6}); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Write: got %v, want ErrUnsupportedPlatform", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state file should not exist after unsupported write: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tmp file should be removed after unsupported write: %v", err)
	}
}
