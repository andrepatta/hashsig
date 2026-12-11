// Package state declares the persistence contract used by the stateful
// signing wrapper (shrincs.StatefulKey). It exposes only the StateIO
// interface and the CRC trailer helpers that a custom implementation
// needs to produce the canonical on-disk shape — no filesystem code
// lives here. Callers who want the default filesystem-backed
// implementation import a sibling package; callers who want to route
// the blob through a keystore, database, HSM, or encrypted file
// implement StateIO directly.
//
// On-disk shape (the "canonical wire form"):
//
//	[N-byte body][4-byte CRC32-IEEE over body, big-endian]
//
// The CRC catches single-bit / partial-write corruption that a
// cached-root equality check alone would miss. Combined with the
// wrapper-layer cached roots, tamper survives only if both the CRC
// and the roots are coordinated — vanishingly unlikely for natural
// disk corruption.

package state

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
)

// ErrCorrupted is surfaced when a persisted state blob fails the CRC
// trailer check, is the wrong length, or otherwise cannot be trusted.
var ErrCorrupted = errors.New("state: state blob missing or corrupted")

// CRCLen is the number of trailer bytes appended to each body.
const CRCLen = 4

// StateIO is the persistence hook used by stateful signing keys to
// load and atomically rewrite their state blob.
//
// Contract:
//   - Read returns the stored body bytes, or an error wrapping
//     os.ErrNotExist for a fresh key with no prior state. Callers
//     distinguish via errors.Is(err, os.ErrNotExist).
//   - Write atomically replaces the stored body with data. Must be
//     durable enough that a crash after return leaves either the new
//     body visible on next read, or the old — never a partial write.
//   - A nil StateIO value passed to a key constructor means "no
//     persistence"; the key operates purely in memory.
type StateIO interface {
	Read() ([]byte, error)
	Write(data []byte) error
}

// AppendCRC returns body with its CRC32-IEEE trailer appended. Exposed
// so custom StateIO implementations can produce the same on-disk wire
// shape, keeping the CRC trailer protective even when the bytes live
// inside an encrypted container.
func AppendCRC(body []byte) []byte {
	out := make([]byte, len(body)+CRCLen)
	copy(out, body)
	crc := crc32.ChecksumIEEE(body)
	binary.BigEndian.PutUint32(out[len(body):], crc)
	return out
}

// StripAndVerifyCRC is the inverse of AppendCRC. Returns the body
// without the trailer; ErrCorrupted on length or checksum error.
func StripAndVerifyCRC(data []byte) ([]byte, error) {
	if len(data) < CRCLen {
		return nil, ErrCorrupted
	}
	body := data[:len(data)-CRCLen]
	want := binary.BigEndian.Uint32(data[len(data)-CRCLen:])
	if crc32.ChecksumIEEE(body) != want {
		return nil, ErrCorrupted
	}
	return body, nil
}
