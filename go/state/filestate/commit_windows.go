//go:build windows

package filestate

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	moveFileReplaceExisting = 0x1
	moveFileWriteThrough    = 0x8
)

var procMoveFileExW = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

// commitFile replaces path with tmp and makes the replacement durable:
// steps 3 and 4 of the persistence order in the package documentation.
// The caller has already flushed tmp (f.Sync calls FlushFileBuffers).
//
// The move uses MoveFileExW with MOVEFILE_REPLACE_EXISTING |
// MOVEFILE_WRITE_THROUGH. Microsoft spells out the write-through flush
// only for a move done as copy and delete, which happens across volumes,
// and tmp is always on the same volume as path. So, as on Unix, the
// parent directory is flushed after the move. Any failure fails the
// write.
func commitFile(tmp, path string) error {
	from, err := syscall.UTF16PtrFromString(tmp)
	if err != nil {
		os.Remove(tmp)
		return err
	}
	to, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		os.Remove(tmp)
		return err
	}
	r1, _, callErr := procMoveFileExW.Call(
		uintptr(unsafe.Pointer(from)),
		uintptr(unsafe.Pointer(to)),
		moveFileReplaceExisting|moveFileWriteThrough,
	)
	if r1 == 0 {
		os.Remove(tmp)
		return &os.LinkError{Op: "rename", Old: tmp, New: path, Err: callErr}
	}
	return syncDir(filepath.Dir(path))
}

// syncDir flushes the directory dir, the Windows counterpart of fsync on
// a directory. FlushFileBuffers needs a handle with write access, and
// os.Open opens a directory read-only, so the handle comes from
// CreateFile with GENERIC_WRITE. FILE_FLAG_BACKUP_SEMANTICS is required
// to open a directory at all. Neither needs administrator rights.
// Microsoft does not document what flushing a directory guarantees for a
// rename, as Linux does for fsync.
func syncDir(dir string) error {
	p, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer syscall.CloseHandle(h)
	if err := syscall.FlushFileBuffers(h); err != nil {
		return &os.PathError{Op: "sync", Path: dir, Err: err}
	}
	return nil
}

const commitSupported = true
