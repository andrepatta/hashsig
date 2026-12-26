//go:build unix

package filestate

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A directory that cannot be opened to sync it fails the write, rather
// than leaving the rename's durability unknown.
func TestWriteFailsWhenDirCannotBeSynced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state")
	// Write and search permission let the rename succeed; without read
	// permission the directory cannot be opened to sync it.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	restore := func() { os.Chmod(dir, 0o700) }
	t.Cleanup(restore)

	err := WriteFile(statePath, []byte{1, 2, 3})
	restore()
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("WriteFile: got %v, want permission error", err)
	}
	// Confirm failure occurred at step 4 (after tmp was renamed into place).
	if _, statErr := os.Stat(statePath); statErr != nil {
		t.Fatalf("expected renamed state file to exist: %v", statErr)
	}
	if _, statErr := os.Stat(statePath + ".tmp"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected tmp file to be gone after rename: %v", statErr)
	}
}
