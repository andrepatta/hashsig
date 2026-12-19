package shrincs

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io/fs"
	"math"
	"sync"

	"github.com/andrepatta/hashsig/go/state"
)

// State errors.
var (
	// ErrStateExists reports that NewStatefulKey found existing state:
	// the key may already have signed, so starting again from counter 0
	// could reuse a leaf.
	ErrStateExists = errors.New("shrincs: state already exists for this key")
	// ErrStateMissing reports that OpenStatefulKey found no state. A key
	// whose state is gone must sign statelessly (see Restore).
	ErrStateMissing = errors.New("shrincs: no state for this key")
	// ErrStateCorrupted reports unreadable or inconsistent state.
	ErrStateCorrupted = errors.New("shrincs: state missing, corrupted or for another key")
)

// State record layout, stored through state.StateIO:
//
//	version (1) = 1
//	sf_structure (2)
//	public key (48)
//	flags (1): bit 0 set records exhaustion of the counter range
//	state counter (8, big-endian): stateful signatures issued so far
const (
	stateVersion   = 1
	stateLen       = 1 + 2 + PublicKeySize + 1 + 8
	flagExhausted  = 0x01
	optRandSize    = 16
	stateCounterAt = stateLen - 8
	stateFlagsAt   = stateLen - 9
)

// GenerateSeed returns a fresh 48-byte key-generation seed from crypto/rand.
func GenerateSeed() ([]byte, error) {
	seed := make([]byte, SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// StatefulKey is a SHRINCS key pair together with its persistent state
// counter. It signs on the stateful path while the counter selects a leaf
// and on the stateless path afterwards.
//
// Before each stateful signature it durably records the next counter (or,
// at the end of the 64-bit counter range, a record of exhaustion), and
// only then signs (BIP "On Managing State"). Signing is serialized per
// key. If the StateIO is a state.Locker (filestate is), the counter is
// read, advanced and stored under its lock, so other processes holding
// the same state never get the same counter; wrap the StateIO in
// advisorylock to keep other processes out altogether.
type StatefulKey struct {
	mu        sync.Mutex
	sk        []byte
	pk        []byte
	structure Structure
	io        state.StateIO
}

// NewStatefulKey generates the key pair for seed and st and starts its
// state at counter 0. It fails with ErrStateExists if io already holds
// state. Use OpenStatefulKey to resume an existing key, and Restore to
// sign with a key whose state is unavailable.
func NewStatefulKey(seed []byte, st Structure, io state.StateIO) (*StatefulKey, error) {
	if io == nil {
		return nil, errors.New("shrincs: nil StateIO")
	}
	if _, err := io.Read(); err == nil {
		return nil, ErrStateExists
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	sk, pk, err := Keygen(seed, st)
	if err != nil {
		return nil, err
	}
	k := &StatefulKey{sk: sk, pk: pk, structure: st, io: io}
	// Check again and write under the state lock, so that two creators of
	// one state cannot both start at counter 0.
	unlock, err := lockState(io)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := io.Read(); err == nil {
		return nil, ErrStateExists
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := k.write(0, 0); err != nil {
		return nil, err
	}
	return k, nil
}

// lockState takes the exclusive lock of a state.Locker for the length of
// one read-then-write of the state and returns the function releasing it.
// For any other StateIO it does nothing, and the caller is serialized by
// the StatefulKey mutex only.
func lockState(io state.StateIO) (unlock func(), err error) {
	l, ok := io.(state.Locker)
	if !ok {
		return func() {}, nil
	}
	if err := l.Lock(); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() { once.Do(func() { _ = l.Unlock() }) }, nil
}

// OpenStatefulKey resumes the key whose state io holds. It regenerates
// the key pair from seed and the stored structure and checks it against
// the stored public key.
func OpenStatefulKey(seed []byte, io state.StateIO) (*StatefulKey, error) {
	if io == nil {
		return nil, errors.New("shrincs: nil StateIO")
	}
	body, err := io.Read()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrStateMissing
	}
	if err != nil {
		return nil, err
	}
	if len(body) != stateLen || body[0] != stateVersion {
		return nil, ErrStateCorrupted
	}
	st := Structure{body[1], body[2]}
	sk, pk, err := Keygen(seed, st)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(body[3:3+PublicKeySize], pk) {
		return nil, ErrStateCorrupted
	}
	return &StatefulKey{sk: sk, pk: pk, structure: st, io: io}, nil
}

// PublicKey returns the 48-byte public key.
func (k *StatefulKey) PublicKey() []byte { return append([]byte(nil), k.pk...) }

// Structure returns the FXMSS tree structure.
func (k *StatefulKey) Structure() Structure { return k.structure }

// Counter returns the persisted state counter and whether exhaustion has
// been recorded.
func (k *StatefulKey) Counter() (ctr uint64, exhausted bool, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.read()
}

func (k *StatefulKey) read() (uint64, bool, error) {
	body, err := k.io.Read()
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, state.ErrCorrupted) {
			return 0, false, ErrStateCorrupted
		}
		return 0, false, err
	}
	if len(body) != stateLen || body[0] != stateVersion ||
		body[1] != k.structure.Shape || body[2] != k.structure.Depth ||
		!bytes.Equal(body[3:3+PublicKeySize], k.pk) || body[stateFlagsAt]&^flagExhausted != 0 {
		return 0, false, ErrStateCorrupted
	}
	return binary.BigEndian.Uint64(body[stateCounterAt:]), body[stateFlagsAt]&flagExhausted != 0, nil
}

func (k *StatefulKey) write(ctr uint64, flags byte) error {
	body := make([]byte, 0, stateLen)
	body = append(body, stateVersion, k.structure.Shape, k.structure.Depth)
	body = append(body, k.pk...)
	body = append(body, flags)
	body = binary.BigEndian.AppendUint64(body, ctr)
	return k.io.Write(body)
}

// Sign signs msg under ctx. While the persisted counter selects a leaf it
// first persists the advanced state and then signs statefully; otherwise
// it signs statelessly with fresh randomness. If the state cannot be read
// it returns ErrStateCorrupted and does not sign: sign through Restore
// instead.
func (k *StatefulKey) Sign(msg, ctx []byte) ([]byte, error) {
	if len(ctx) > MaxContextLen {
		return nil, ErrContextTooLong
	}
	k.mu.Lock()
	defer k.mu.Unlock()

	// Read, advance and store under the state lock: no other holder of the
	// state, in this process or another, can read the same counter.
	unlock, err := lockState(k.io)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ctr, exhausted, err := k.read()
	if err != nil {
		return nil, err
	}
	if !exhausted {
		if _, _, ok := SfLeafSelect(k.structure, &ctr); ok {
			// Store, then sign.
			if err := k.write(advance(ctr)); err != nil {
				return nil, err
			}
			// The counter is consumed for good; signing needs no lock.
			unlock()
			return Sign(msg, ctx, k.sk, &ctr, nil)
		}
	}
	unlock()
	return signStateless(msg, ctx, k.sk)
}

// advance returns the state to persist before signing with ctr: the next
// counter, or a record of exhaustion when ctr is the last counter of the
// 64-bit range.
func advance(ctr uint64) (uint64, byte) {
	if ctr == math.MaxUint64 {
		return ctr, flagExhausted
	}
	return ctr + 1, 0
}

func signStateless(msg, ctx, sk []byte) ([]byte, error) {
	var optRand [optRandSize]byte
	if _, err := rand.Read(optRand[:]); err != nil {
		return nil, err
	}
	return Sign(msg, ctx, sk, nil, optRand[:])
}

// RestoredKey is a SHRINCS key pair without state, e.g. regenerated from
// a seed backup. It signs only on the stateless path.
type RestoredKey struct {
	sk []byte
	pk []byte
}

// Restore regenerates the key pair for seed and st for stateless signing.
func Restore(seed []byte, st Structure) (*RestoredKey, error) {
	sk, pk, err := Keygen(seed, st)
	if err != nil {
		return nil, err
	}
	return &RestoredKey{sk: sk, pk: pk}, nil
}

// PublicKey returns the 48-byte public key.
func (k *RestoredKey) PublicKey() []byte { return append([]byte(nil), k.pk...) }

// Sign signs msg under ctx on the stateless path with fresh randomness.
func (k *RestoredKey) Sign(msg, ctx []byte) ([]byte, error) {
	return signStateless(msg, ctx, k.sk)
}
