// Multi-address SHRINCS support per paper §14: precompute N independent
// SHRINCS public keys under a single root seed so the software wallet
// (or on-chain consumer) can draw from a pool without ever contacting
// the hardware wallet mid-flow.
//
// Paper §14 (second-to-last paragraph):
//
//	For now, the most straightforward solution is for the hardware
//	wallet to precompute multiple public keys (each consisting of a
//	public parameter and Merkle root, usually well under 512 bits
//	total) and transmit them to the software wallet. When the
//	available pool is exhausted, the software wallet requests
//	additional public keys.
//
// Each pool member is a fully-formed `StatefulKey` with its own
// 32-byte sub-seed and its own `StateIO` backend. Sub-seeds are
// derived hardened-only (package `hd`) at monotonically increasing
// indices from 0. Two pools built from the same `rootSeed` produce
// byte-identical members in the same order.

package shrincs

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/andrepatta/hashsig/go/hd"
	"github.com/andrepatta/hashsig/go/sphincs"
	"github.com/andrepatta/hashsig/go/state"
)

// StateIOFactory returns a `state.StateIO` backend for the pool member
// at `index`. Typical implementations open a distinct file per index
// (`filestate.New(filepath.Join(dir, fmt.Sprintf("shrincs-%d.state",
// index)))`), but any caller-chosen backend works — HSM slot,
// in-memory, custom DB — so long as indices get distinct writers.
// Returning nil skips persistence for that member (in-memory only),
// which is normally a bug outside test code.
type StateIOFactory func(index uint32) state.StateIO

// StatefulKeyPool holds a monotonically-indexed list of SHRINCS
// `StatefulKey` members derived from a single root seed. Members are
// independent — each has its own 32-byte PK, its own UXMSS state, and
// its own persistence backend — but they share the pool's serialization
// of member lookup and grow operations.
//
// Zero value is invalid; use `NewStatefulKeyPool`.
type StatefulKeyPool struct {
	masterSeed []byte
	masterCC   []byte
	ioFactory  StateIOFactory
	sp         sphincs.SPHINCSParams
	members    []*StatefulKey
	mu         sync.Mutex
}

// ErrPoolExhausted is returned by `Sign` when every pool member's
// UXMSS budget (and therefore stateful-path budget) is spent. The
// caller can either `Grow` to add more members or fall back to
// per-member stateless signing at the `RestoredKey` layer.
var ErrPoolExhausted = errors.New("shrincs: pool has no member with remaining UXMSS slots")

// NewStatefulKeyPool constructs a pool with `poolSize` initial
// members. `rootSeed` is the opaque master entropy (typically a
// BIP39-derived 64-byte wallet seed); member `i` has sub-seed
// `hd.DeriveChild(hd.DeriveMaster(rootSeed), i)`.
//
// Keygen cost scales linearly with `poolSize`: at paper fallback
// parameters the SPHINCS+ hypertree keygen dominates each member's
// construction, so a 10-member pool takes on the order of tens of
// seconds. `ctx` is checked between members so a shutdown interrupts
// partially-built pools cleanly.
func NewStatefulKeyPool(
	ctx context.Context,
	rootSeed []byte,
	poolSize uint32,
	ioFactory StateIOFactory,
) (*StatefulKeyPool, error) {
	return newStatefulKeyPoolWithParams(ctx, rootSeed, poolSize, ioFactory, fallbackSPHINCS())
}

// newStatefulKeyPoolWithParams is the test-friendly constructor that
// accepts an explicit SPHINCS+ fallback geometry so callers can swap
// in the shipped paper params or an alternative such as Liquid.
func newStatefulKeyPoolWithParams(
	ctx context.Context,
	rootSeed []byte,
	poolSize uint32,
	ioFactory StateIOFactory,
	sp sphincs.SPHINCSParams,
) (*StatefulKeyPool, error) {
	if poolSize == 0 {
		return nil, errors.New("shrincs: poolSize must be > 0")
	}
	if ioFactory == nil {
		return nil, errors.New("shrincs: ioFactory must not be nil")
	}
	masterSeed, masterCC, err := hd.DeriveMaster(rootSeed)
	if err != nil {
		return nil, fmt.Errorf("shrincs pool: derive master: %w", err)
	}
	p := &StatefulKeyPool{
		masterSeed: masterSeed,
		masterCC:   masterCC,
		ioFactory:  ioFactory,
		sp:         sp,
		members:    make([]*StatefulKey, 0, poolSize),
	}
	if err := p.growLocked(ctx, poolSize); err != nil {
		return nil, err
	}
	return p, nil
}

// growLocked appends `n` members at the current tail. Caller must hold
// `p.mu` (or be inside the constructor, where concurrent access is
// impossible).
func (p *StatefulKeyPool) growLocked(ctx context.Context, n uint32) error {
	start := uint32(len(p.members))
	for i := uint32(0); i < n; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		index := start + i
		subSeed, _, err := hd.DeriveChild(p.masterSeed, p.masterCC, index)
		if err != nil {
			return fmt.Errorf("shrincs pool: derive child %d: %w", index, err)
		}
		var seed [32]byte
		copy(seed[:], subSeed)
		io := p.ioFactory(index)
		k, err := newStatefulKeyWithParams(ctx, seed, io, shrincsWOTSPlusC(), p.sp)
		if err != nil {
			return fmt.Errorf("shrincs pool: member %d: %w", index, err)
		}
		p.members = append(p.members, k)
	}
	return nil
}

// Grow extends the pool by `n` members at monotonically-continuing
// indices. The caller can then read the newly-appended public keys via
// `PublicKeys()` and ship them on-chain / to the software wallet.
func (p *StatefulKeyPool) Grow(ctx context.Context, n uint32) error {
	if n == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.growLocked(ctx, n)
}

// Len reports the current number of pool members.
func (p *StatefulKeyPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.members)
}

// PublicKeys returns a snapshot of every member's 32-byte SHRINCS
// public key, in index order. The caller owns the returned slice.
func (p *StatefulKeyPool) PublicKeys() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]byte, len(p.members))
	for i, m := range p.members {
		out[i] = append([]byte(nil), m.PublicKey...)
	}
	return out
}

// Sign dispatches to the lowest-index member whose UXMSS stateful
// budget still has slots, returning the resulting `*Sig` along with
// the `memberIndex` that produced it. Callers need `memberIndex` to
// identify which public key the signature binds to.
//
// Returns `ErrPoolExhausted` when every member's stateful budget is
// spent. The pool deliberately does NOT fall through to stateless
// fallback at the pool level — stateless signing is always available
// per-member by constructing a `RestoredKey` from the same sub-seed,
// but silently mixing stateful and stateless sigs under one pool
// hides the "stateful budget exceeded" signal wallet policy may want
// to act on (e.g. rotate to a fresh pool).
func (p *StatefulKeyPool) Sign(ctx context.Context, msg []byte) (*Sig, uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, m := range p.members {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		// Member handles its own StateIO reload + persist. Counter on
		// the in-memory struct may lag disk; `m.Sign` refreshes it
		// before using. We still use the in-memory field as a cheap
		// pre-filter: a stale "below budget" Counter results in one
		// extra member.Sign attempt at worst.
		if m.Counter >= m.NumSlots() {
			continue
		}
		sig, err := m.Sign(ctx, msg)
		if err != nil {
			return nil, 0, err
		}
		// Reject the stateless-fallback case at the pool layer — see
		// the func-level rationale on fallback policy.
		if !sig.IsStateful() {
			// Member's stateful budget is actually exhausted on disk;
			// skip to the next member.
			continue
		}
		return sig, uint32(i), nil
	}
	return nil, 0, ErrPoolExhausted
}

// MemberPublicKey returns member `i`'s 32-byte SHRINCS public key, or
// nil if `i >= Len()`.
func (p *StatefulKeyPool) MemberPublicKey(i uint32) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if int(i) >= len(p.members) {
		return nil
	}
	return append([]byte(nil), p.members[i].PublicKey...)
}
