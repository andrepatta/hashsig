//go:build windows

package filestate

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// A directory flush that fails after the move fails the write, as
// TestWriteFailsWhenDirCannotBeSynced checks on Unix. Denying the current
// user FILE_WRITE_EA on the directory stops syncDir from opening it with
// GENERIC_WRITE, while creating the tmp file and moving it into place,
// which need only FILE_ADD_FILE, still succeed.
func TestWriteFailsWhenDirCannotBeSynced(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state")
	denyWriteEA(t, dir)
	if err := syncDir(dir); err == nil {
		t.Skip("denying FILE_WRITE_EA did not stop the directory flush " +
			"(filesystem without ACLs, or backup privilege enabled)")
	}

	body := []byte{1, 2, 3}
	err := WriteFile(statePath, body)
	if !errors.Is(err, os.ErrPermission) {
		t.Fatalf("WriteFile: got %v, want permission error", err)
	}
	// The failure came from the directory flush: the move had already
	// put the new state in place.
	got, readErr := ReadFile(statePath, len(body))
	if readErr != nil {
		t.Fatalf("expected the moved state file: %v", readErr)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("state = %v, want %v", got, body)
	}
	if _, statErr := os.Stat(statePath + ".tmp"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected tmp file to be gone after the move: %v", statErr)
	}
}

// denyWriteEA denies the current user FILE_WRITE_EA on dir until the test
// ends. icacls ships with Windows. Without (OI)/(CI) inheritance flags the
// deny covers the directory itself, not files created in it.
func denyWriteEA(t *testing.T, dir string) {
	t.Helper()
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	user, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("icacls", dir, "/deny", "*"+sid+":(WEA)").CombinedOutput()
	if err != nil {
		t.Skipf("icacls could not deny FILE_WRITE_EA: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("icacls", dir, "/remove:d", "*"+sid).Run() })
}

// The directory flush works without administrator rights, and a
// directory that cannot be opened fails it.
func TestSyncDir(t *testing.T) {
	dir := t.TempDir()
	if err := syncDir(dir); err != nil {
		t.Fatalf("syncDir(%q): %v", dir, err)
	}
	if err := syncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("syncDir on a missing directory succeeded")
	}
}

// A replace that Windows refuses fails the write, removes the tmp file
// and leaves the old state intact. Go opens files without
// FILE_SHARE_DELETE, so an open handle on the state file blocks the
// replace.
func TestWriteFailsWhenStateFileIsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	old := []byte{1, 2, 3}
	if err := WriteFile(path, old); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	err = WriteFile(path, []byte{4, 5, 6})
	f.Close()
	if err == nil {
		t.Fatal("WriteFile succeeded while the state file was open")
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tmp file left behind: %v", err)
	}
	got, err := ReadFile(path, len(old))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, old) {
		t.Fatalf("state = %v, want the old body %v", got, old)
	}
}
