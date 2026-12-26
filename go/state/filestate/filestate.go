// Package filestate implements the default filesystem-backed StateIO
// used by the stateful signing wrappers. It is deliberately a separate
// import from the core state package so the wrappers themselves do not
// pull in any filesystem code — callers opt in by importing this
// package.
//
// Persistence order (atomic, durable):
//
//  1. write body+CRC into <path>.tmp
//  2. fsync the tmp file
//  3. rename tmp -> path
//  4. fsync the parent directory (so the rename hits disk too)
//
// Write returns nil only after all four steps succeed, so a caller that
// signs after Write returns (shrincs.StatefulKey does) never signs with
// a counter whose advance a crash could still undo. A crash before Write
// returns leaves the old body or the new one, never a partial write;
// either is safe, because nothing has been signed with the counter being
// stored yet. If any step fails, Write returns the error and the caller
// must not sign.

package filestate

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"

	"github.com/andrepatta/hashsig/go/state"
)

// ErrUnsupportedPlatform is returned by WriteFile on platforms where it
// cannot flush a directory to make the rename durable: currently anything
// outside the Go unix and windows build-constraint groups.
var ErrUnsupportedPlatform = errors.New("filestate: platform has no durable commit support")

// New returns a filesystem-backed StateIO at path, or nil if path is
// empty. The stateful key constructors reject a nil StateIO.
func New(path string) state.StateIO {
	if path == "" {
		return nil
	}
	return &FileStateIO{Path: path}
}

// FileStateIO is the default filesystem-backed StateIO. Body is stored
// with a CRC32-IEEE trailer for integrity, atomically written via
// write-then-rename with parent-dir fsync.
type FileStateIO struct {
	Path string
}

// Read loads and CRC-verifies the file body. Returns os.ErrNotExist
// (as raised by os.ReadFile) if absent; state.ErrCorrupted on CRC or
// length errors. The body length is not validated here — callers check
// it against their own schema after Read returns.
func (f *FileStateIO) Read() ([]byte, error) {
	if f == nil || f.Path == "" {
		return nil, errors.New("filestate: nil or empty FileStateIO")
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, err
	}
	if len(data) < state.CRCLen {
		return nil, state.ErrCorrupted
	}
	body := data[:len(data)-state.CRCLen]
	want := binary.BigEndian.Uint32(data[len(data)-state.CRCLen:])
	if crc32.ChecksumIEEE(body) != want {
		return nil, state.ErrCorrupted
	}
	return body, nil
}

// Write delegates to WriteFile, which performs atomic write-then-rename
// with CRC32 trailer and parent-dir fsync.
func (f *FileStateIO) Write(data []byte) error {
	if f == nil || f.Path == "" {
		return errors.New("filestate: nil or empty FileStateIO")
	}
	return WriteFile(f.Path, data)
}

// WriteFile writes body to path durably with a CRC32 trailer.
func WriteFile(path string, body []byte) error {
	return writeFile(path, body, commitFile)
}

func writeFile(path string, body []byte, commit func(tmp, path string) error) error {
	if path == "" {
		return errors.New("filestate: empty path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	out := state.AppendCRC(body)

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	// commit atomically renames tmp -> path and makes the rename durable.
	// Until the parent directory is synced, a crash can bring back the old
	// body after the caller has already signed with the counter it held, so
	// any failure here is a failed write.
	return commit(tmp, path)
}

// ReadFile reads path and verifies the CRC32 trailer against the
// expected body length. Returns the body without the trailer;
// state.ErrCorrupted on any size or checksum mismatch (callers
// distinguish file-missing via os.IsNotExist on a raw os.ReadFile if
// they need init-on-absent semantics).
func ReadFile(path string, expectedBodyLen int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) != expectedBodyLen+state.CRCLen {
		return nil, state.ErrCorrupted
	}
	body := data[:expectedBodyLen]
	want := binary.BigEndian.Uint32(data[expectedBodyLen:])
	if crc32.ChecksumIEEE(body) != want {
		return nil, state.ErrCorrupted
	}
	return body, nil
}
