package advisorylock

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/andrepatta/hashsig/go/state"
	"github.com/andrepatta/hashsig/go/state/filestate"
)

func skipIfUnsupported(t *testing.T) {
	t.Helper()
	// The lock_other.go stub covers non-unix platforms. Skip tests
	// cleanly there rather than hard-fail — the wrapper's surface is
	// intentional: callers should see ErrUnsupportedPlatform from
	// Open, which is itself the test in TestOpen_UnsupportedPlatform.
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("advisory lock not supported on this GOOS")
	}
}

func newInnerIO(t *testing.T, name string) (state.StateIO, string) {
	t.Helper()
	dir := t.TempDir()
	statePath := filepath.Join(dir, name+".state")
	return filestate.New(statePath), filepath.Join(dir, name+".lock")
}

func TestOpen_HappyPath(t *testing.T) {
	skipIfUnsupported(t)
	inner, lockPath := newInnerIO(t, "happy")
	al, err := Open(inner, lockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })

	payload := []byte("hello advisorylock")
	if err := al.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := al.Read()
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, payload)
	}

	// Lock file exists on disk after Open — catches a regression
	// where Open silently no-ops the lock-file creation.
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("lock file missing after Open: %v", err)
	}
}

func TestOpen_ContentionSameProcess(t *testing.T) {
	skipIfUnsupported(t)
	inner, lockPath := newInnerIO(t, "contend")
	first, err := Open(inner, lockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close() })

	// Second Open on the same lockPath must fail with ErrLockContended
	// while the first is held. On Linux/BSD flock is per-fd, so a
	// same-process second open contends just like a second process.
	second, err := Open(inner, lockPath)
	if err == nil {
		_ = second.Close()
		t.Fatal("second Open accepted while first was held")
	}
	if !errors.Is(err, ErrLockContended) {
		t.Fatalf("expected ErrLockContended, got %v", err)
	}
}

func TestOpen_ReleaseAllowsReopen(t *testing.T) {
	skipIfUnsupported(t)
	inner, lockPath := newInnerIO(t, "release")

	first, err := Open(inner, lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// After Close, a second Open must succeed.
	second, err := Open(inner, lockPath)
	if err != nil {
		t.Fatalf("second Open after release: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
}

func TestClose_Idempotent(t *testing.T) {
	skipIfUnsupported(t)
	inner, lockPath := newInnerIO(t, "idem")
	al, err := Open(inner, lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := al.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestOpen_RejectsNilInner(t *testing.T) {
	if _, err := Open(nil, filepath.Join(t.TempDir(), "x.lock")); err == nil {
		t.Fatal("accepted nil inner")
	}
}

func TestOpen_RejectsEmptyLockPath(t *testing.T) {
	inner, _ := newInnerIO(t, "empty")
	if _, err := Open(inner, ""); err == nil {
		t.Fatal("accepted empty lockPath")
	}
}

func TestReadWrite_AfterCloseFails(t *testing.T) {
	skipIfUnsupported(t)
	inner, lockPath := newInnerIO(t, "postclose")
	al, err := Open(inner, lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := al.Read(); err == nil {
		t.Fatal("Read after Close succeeded")
	}
	if err := al.Write([]byte("x")); err == nil {
		t.Fatal("Write after Close succeeded")
	}
}
