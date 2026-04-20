package filestate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrepatta/hashsig/go/state"
)

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := WriteFile(path, body); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := ReadFile(path, len(body))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("body mismatch: got %x want %x", got, body)
	}
}

// TestCRCRejectsCorruption flips a byte inside the body and expects
// the read to fail with state.ErrCorrupted.
func TestCRCRejectsCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := WriteFile(path, body); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[3] ^= 0x01 // flip a body byte
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path, len(body)); err != state.ErrCorrupted {
		t.Fatalf("expected state.ErrCorrupted, got %v", err)
	}
}

// TestRejectsWrongLength rejects a file of unexpected length (legacy
// format / external tampering).
func TestRejectsWrongLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(path, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path, 8); err != state.ErrCorrupted {
		t.Fatalf("expected state.ErrCorrupted, got %v", err)
	}
}

// TestNoSilentReinitOnCorruption ensures a corrupt counter byte
// triggers state.ErrCorrupted rather than the file-missing reinit path
// that would reset counters to 0 (catastrophic for stateful sigs).
func TestNoSilentReinitOnCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	body := make([]byte, 16)
	body[0] = 0xAA
	if err := WriteFile(path, body); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the counter region.
	raw[0] ^= 0xFF
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ReadFile(path, len(body))
	if err != state.ErrCorrupted {
		t.Fatalf("counter corruption must be detected, got %v", err)
	}
	// And the file must not have been silently reset.
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatalf("read should not have removed the file: %v", statErr)
	}
}

func TestFileStateIO_Corruption(t *testing.T) {
	tmp := t.TempDir() + "/s"
	f := &FileStateIO{Path: tmp}
	if err := f.Write([]byte("hello")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	data, err := os.ReadFile(tmp)
	if err != nil {
		t.Fatal(err)
	}
	data[0] ^= 0xFF
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Read(); !errors.Is(err, state.ErrCorrupted) {
		t.Fatalf("Read after tamper: got %v want state.ErrCorrupted", err)
	}
}

func TestFileStateIO_MissingReturnsNotExist(t *testing.T) {
	tmp := t.TempDir() + "/missing"
	f := &FileStateIO{Path: tmp}
	_, err := f.Read()
	if err == nil {
		t.Fatal("Read of missing file: got nil err")
	}
	if !os.IsNotExist(err) && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Read of missing: got %v want os.ErrNotExist", err)
	}
}

func TestNewWithEmptyPathReturnsNil(t *testing.T) {
	if io := New(""); io != nil {
		t.Fatalf("New(\"\") = %v, want nil", io)
	}
}
