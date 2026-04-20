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
// A crash anywhere before step 3 leaves only the (untracked) tmp file.
// A crash between steps 3 and 4 may, on some filesystems, present the
// rename as un-applied after reboot — Read then sees the old body,
// which is safe (counters never go backwards).

package filestate

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"

	"github.com/andrepatta/hashsig/go/state"
)

// New returns a filesystem-backed StateIO at path, or nil if path is
// empty (nil StateIO disables persistence inside the wrappers).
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
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	// fsync parent dir so the rename is durable. Best-effort: some
	// filesystems (e.g. tmpfs in CI) reject Sync on directories with
	// EINVAL — treat that as benign.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil
	}
	defer dir.Close()
	_ = dir.Sync()
	return nil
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
