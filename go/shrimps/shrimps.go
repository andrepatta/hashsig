// SHRIMPS wrapper: two SPHINCS+ (W+C P+FP) instances running under a
// single combined public key. Per Kudinov & Nick, "Hash-based Signature
// Schemes for Bitcoin" (IACR eprint 2025/2203) +
// delvingbitcoin.org/t/2355, parameterized per spec/.
//
// Key structure:
//
//	         SHRIMPS_pk (32 B, on-chain)
//	       = PK.seed (16 B) || combined_root (16 B)
//	         combined_root = H(pk_compact || pk_fallback)
//	    __________________|___________________
//	   /                                      \
//	 pk_compact (16 B root)          pk_fallback (16 B root)
//	 SPHINCS+ (W+C P+FP)             SPHINCS+ (W+C P+FP)
//	 q_s = 2^10 = 1024               q_s = 2^40
//
// PK.seed is shared across both SPHINCS+ instances (one per-wallet
// public parameter feeding every tweakable hash), matching the post
// 2355's note that a single 16-B seed is sufficient for both.
//
// On-wire signature layout (Delving thread 2355: "a SPHINCS+ signature
// from the selected instance plus the sibling instance's public key,
// 16 bytes overhead"):
//
//	Compact:   [SPHINCS+ compact sig][16 B pk_fallback_sibling]
//	Fallback:  [SPHINCS+ fallback sig][16 B pk_compact_sibling]
//
// Dispatch is by length: compactSP.SigSize()+16 and fallbackSP.SigSize()+16
// are disjoint at shipped paper params (2564 vs 4052), so no
// tag byte is needed. The signer binds the SHRIMPS composite root into
// SPHINCS+ H_msg (same technique as SHRINCS §B.3 / the Blockstream
// Simplicity verifier), so the verifier recovers the active pk via
// SPHINCS+.PKFromSig and validates the composite-root binding at the
// SHRIMPS layer. Device counters are wallet-layer bookkeeping and live
// in the state file, not on the wire.
//
// State-file layout (32 bytes, atomic write-then-rename):
//
//	[8 B device_counter BE]          ← compact-instance sig count
//	[8 B fallback_counter BE]        ← fallback-instance sig count
//	[16 B combined_root_cached]      ← detect seed mismatch on reload
//
// Parameter choices:
//   - compact SPHINCS+: (H=12, D=1, K=8, ALog2=17, w=16) at q_s=2^10 —
//     the Jonas-highlighted row from Delving thread 2355, not a paper
//     Table 1 row.
//   - fallback SPHINCS+: (H=40, D=5, K=11, ALog2=14, w=256) at q_s=2^40 —
//     the bold W+C P+FP row in paper Table 1. K=11 uses the unbalanced
//     PORS+FP tree path.
//
// Keygen at paper params takes a few seconds and is dominated by the
// fallback hypertree.

package shrimps

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/pors"
	"github.com/andrepatta/hashsig/go/sphincs"
	"github.com/andrepatta/hashsig/go/state"
	"github.com/andrepatta/hashsig/go/wotsc"
)

var (
	// ErrCounterExhausted is returned when both the compact and fallback
	// budgets are spent and no further signature can be issued.
	ErrCounterExhausted = errors.New("shrimps: all signing slots exhausted")
	// ErrStateCorrupted is returned when the persisted state blob fails
	// the CRC trailer check, the cached-root integrity check, or has an
	// unexpected length.
	ErrStateCorrupted = errors.New("shrimps: state file missing or corrupted")
	// ErrDeviceInUse is returned by NewKey when another live Key in the
	// same process already holds the same (seed, DeviceID) slot. Callers
	// must Close the live Key first — the registry is in-process only
	// and is cleared on process exit.
	ErrDeviceInUse = errors.New("shrimps: device already active for this seed")
)

// DeviceID is a caller-opaque identifier distinguishing signing
// devices that share a wallet seed. Two Keys constructed with the same
// (seed, DeviceID) cannot coexist in the same process — the second
// NewKey call returns ErrDeviceInUse. This is an in-process contract;
// cross-process uniqueness is the caller's responsibility (typically
// enforced via the StateIO backend — e.g. a filesystem lock).
type DeviceID string

const shrimpsN = 16

// pubKeySize: 16 B PK.seed + 16 B combined_root.
const pubKeySize = 2 * shrimpsN

const stateFileLen = 8 + 8 + shrimpsN // 32

// Key is the multi-device SHRIMPS wrapper over two SPHINCS+ instances.
// State is purely accounting (both sub-instances are stateless in the
// crypto sense); counters drive wallet-layer rotation triggers and
// paper-faithful per-device / per-signature bookkeeping.
type Key struct {
	Seed          [32]byte
	Device        DeviceID
	PublicKey     [32]byte // PK.seed(16) || combined_root(16)
	DeviceCounter uint64   // compact SPHINCS+ sigs issued
	FallbackCtr   uint64   // fallback SPHINCS+ sigs issued
	NDev          uint32   // compact budget numerator
	NDsig         uint32   // compact budget per device

	// io persists state between signs. Nil = no persistence (in-memory
	// key only).
	io state.StateIO

	// Cached roots — also persisted to detect seed mismatch.
	compactRoot  []byte // 16 B
	fallbackRoot []byte // 16 B

	// Derived crypto material (not serialized).
	hp            *hash.Params
	compactSP     sphincs.SPHINCSParams
	fallbackSP    sphincs.SPHINCSParams
	skCompact     []byte
	skFallback    []byte
	skPRFCompact  []byte
	skPRFFallback []byte

	mu sync.Mutex

	// Registry bookkeeping — the slot claimed at construction; released
	// by Close. closed guards against double-release.
	regSlot slotKey
	closed  bool
}

// slotKey is the process-wide registry key: (seed, hash(DeviceID)).
// DeviceID is hashed so the map key stays fixed-size and so naive log
// dumps of registry membership don't leak user-chosen identifiers.
type slotKey struct {
	seed   [32]byte
	device [32]byte
}

func newSlotKey(seed [32]byte, device DeviceID) slotKey {
	return slotKey{
		seed:   seed,
		device: sha256.Sum256([]byte(device)),
	}
}

var (
	registryMu sync.Mutex
	registry   = make(map[slotKey]struct{})
)

// Sig carries the 16-B-overhead thread-literal Body plus caller-visible
// accounting metadata (UsesFallback, DeviceCounter) that is NOT on the
// wire. Body is [SPHINCS+ sig][16 B pk_sibling]; verifier dispatches
// between compact and fallback by len(Body).
type Sig struct {
	UsesFallback  bool   // accounting; not on wire
	DeviceCounter uint64 // accounting; not on wire
	Body          []byte // [spsig || pk_sibling]
}

// --- Parameterization -----------------------------------------------------

// compactSPHINCS returns the SPHINCS+ (W+C P+FP) compact-instance
// parameters for q_s = 2^10: (H=12, D=1, K=8, ALog2=17, w=16, S=240,
// MMax=105). This tuple is the Jonas-highlighted compact row from
// Delving thread 2355 (`delvingbitcoin.org/t/2355`); it is NOT a row
// in the paper's Table 1.
func compactSPHINCS() sphincs.SPHINCSParams {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		panic(fmt.Sprintf("shrimps compact: bad WOTS+C params: %v", err))
	}
	return sphincs.SPHINCSParams{
		N:     16,
		H:     12,
		D:     1,
		WOTS:  wp,
		PORS:  pors.PORSParams{N: 16, K: 8, ALog2: 17, RBits: 32, MMax: 105},
		RBits: 32,
	}
}

// compactW256SPHINCS returns the SHRIMPS compact parameter set at
// Winternitz base w=256. Same (H=12, D=1, K=8, ALog2=17, q_s=2^10)
// geometry as compactSPHINCS, but the wider Winternitz base cuts ℓ
// from 32 to 16 chains — halving the WOTS+C body from 516 B to 260 B
// and bringing the SPHINCS+ sig down to 2292 B (vs 2548 B at w=16).
// The tradeoff is ~8.5× verify-side F-call cost per chain (255 vs 15);
// Delving thread 2355 lists w=256 exploration under "relaxing
// verification cost constraints to explore w=256 for potentially
// smaller signatures." `S_{w,n}=2040` is the natural midpoint at
// (ℓ=16, w=256); `MMax=105` is unchanged vs compactSPHINCS — Octopus
// fit depends on the PORS+FP (k, a) geometry, not on w.
func compactW256SPHINCS() sphincs.SPHINCSParams {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 256, 0, 2040, 32)
	if err != nil {
		panic(fmt.Sprintf("shrimps compact-w256: bad WOTS+C params: %v", err))
	}
	return sphincs.SPHINCSParams{
		N:     16,
		H:     12,
		D:     1,
		WOTS:  wp,
		PORS:  pors.PORSParams{N: 16, K: 8, ALog2: 17, RBits: 32, MMax: 105},
		RBits: 32,
	}
}

// fallbackSPHINCS returns the paper-canonical SPHINCS+ (W+C P+FP)
// fallback-instance parameters for q_s = 2^40 — the bold W+C P+FP row
// in paper Table 1: (H=40, D=5, K=11, ALog2=14, w=256, S=2040,
// MMax=118). K=11 requires the unbalanced PORS+FP tree path.
func fallbackSPHINCS() sphincs.SPHINCSParams {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 256, 0, 2040, 32)
	if err != nil {
		panic(fmt.Sprintf("shrimps fallback: bad WOTS+C params: %v", err))
	}
	return sphincs.SPHINCSParams{
		N:     16,
		H:     40,
		D:     5,
		WOTS:  wp,
		PORS:  pors.PORSParams{N: 16, K: 11, ALog2: 14, RBits: 32, MMax: 118},
		RBits: 32,
	}
}


// sigHashN hashes input with SHA-256 and truncates to n bytes.
func sigHashN(input []byte, n int) []byte {
	h := sha256.Sum256(input)
	out := make([]byte, n)
	copy(out, h[:])
	return out
}

// hash256 is double-SHA256 as used inside the SHRIMPS commitment.
// Pulled inline so this package does not depend on any Bitcoin-layer
// code.
func hash256(data []byte) [32]byte {
	first := sha256.Sum256(data)
	return sha256.Sum256(first[:])
}

// deriveMaterial expands the wallet seed into the four sub-seeds +
// shared PK.seed. Paper-convention SHA-256 truncation.
func deriveMaterial(seed [32]byte) (pkSeed, skC, skF, skPRFC, skPRFF []byte) {
	pkSeed = sigHashN(append(seed[:], []byte("hashsig-shrimps-pkseed")...), shrimpsN)
	skC = sigHashN(append(seed[:], []byte("hashsig-shrimps-compact-seed")...), shrimpsN)
	skF = sigHashN(append(seed[:], []byte("hashsig-shrimps-fallback-seed")...), shrimpsN)
	skPRFC = sigHashN(append(seed[:], []byte("hashsig-shrimps-compact-prf")...), shrimpsN)
	skPRFF = sigHashN(append(seed[:], []byte("hashsig-shrimps-fallback-prf")...), shrimpsN)
	return
}

// --- Key construction -----------------------------------------------------

// NewKey derives a SHRIMPS key from a 32-byte seed using paper
// parameters (spec/). Eager keygen: both SPHINCS+ roots are computed at
// construction, which at paper params takes a few seconds dominated by
// the fallback hypertree (h=40, d=5, w=256). ctx is checked between the
// compact and fallback keygen passes so a shutdown mid-construction
// returns ctx.Err() instead of running the full hypertree to
// completion. Callers that need fast construction for tests should use
// newKeyWithParams with smaller SPHINCS+ params instead.
//
// The (seed, device) pair is registered in an in-process table; a
// second NewKey call with the same pair while the first Key is still
// live returns ErrDeviceInUse. Release the slot with Key.Close.
func NewKey(ctx context.Context, seed [32]byte, device DeviceID, io state.StateIO, nDev, nDsig uint32) (*Key, error) {
	return newKeyWithParams(ctx, seed, device, io, nDev, nDsig,
		compactSPHINCS(), fallbackSPHINCS())
}

// newKeyWithParams is the workhorse constructor. The two SPHINCS+
// params describe the compact and fallback instances respectively.
// Tests invoke this directly with the shipped paper params; production goes
// through NewKey.
func newKeyWithParams(
	ctx context.Context,
	seed [32]byte, device DeviceID, io state.StateIO, nDev, nDsig uint32,
	compactSP, fallbackSP sphincs.SPHINCSParams,
) (*Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Claim the (seed, device) slot before any expensive keygen so
	// duplicates fail fast. If anything below errors, release the slot
	// on the way out.
	slot := newSlotKey(seed, device)
	registryMu.Lock()
	if _, exists := registry[slot]; exists {
		registryMu.Unlock()
		return nil, ErrDeviceInUse
	}
	registry[slot] = struct{}{}
	registryMu.Unlock()

	released := false
	releaseOnFail := func() {
		if released {
			return
		}
		registryMu.Lock()
		delete(registry, slot)
		registryMu.Unlock()
		released = true
	}

	pkSeed, skC, skF, skPRFC, skPRFF := deriveMaterial(seed)
	hp := &hash.Params{N: shrimpsN, PKSeed: pkSeed}

	cRoot, err := compactSP.GenPK(hp, skC)
	if err != nil {
		releaseOnFail()
		return nil, fmt.Errorf("shrimps: compact keygen: %w", err)
	}
	if err := ctx.Err(); err != nil {
		releaseOnFail()
		return nil, err
	}
	fRoot, err := fallbackSP.GenPK(hp, skF)
	if err != nil {
		releaseOnFail()
		return nil, fmt.Errorf("shrimps: fallback keygen: %w", err)
	}
	pk := buildPublicKey(pkSeed, cRoot, fRoot)

	k := &Key{
		Seed:          seed,
		Device:        device,
		PublicKey:     pk,
		NDev:          nDev,
		NDsig:         nDsig,
		io:            io,
		compactRoot:   cRoot,
		fallbackRoot:  fRoot,
		hp:            hp,
		compactSP:     compactSP,
		fallbackSP:    fallbackSP,
		skCompact:     skC,
		skFallback:    skF,
		skPRFCompact:  skPRFC,
		skPRFFallback: skPRFF,
		regSlot:       slot,
	}
	if io != nil {
		if err := k.loadOrInit(); err != nil {
			releaseOnFail()
			return nil, err
		}
	}
	return k, nil
}

// Close releases the (seed, DeviceID) registry slot. Callers MUST call
// Close when a Key goes out of active use so the slot is available to
// a fresh construction (e.g. after a device restore). Close is
// idempotent and safe to call from any goroutine.
func (k *Key) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return nil
	}
	k.closed = true
	registryMu.Lock()
	delete(registry, k.regSlot)
	registryMu.Unlock()
	return nil
}

// combinedRoot returns H(compactRoot || fallbackRoot), 16 B.
func combinedRoot(cRoot, fRoot []byte) [shrimpsN]byte {
	buf := make([]byte, 0, len(cRoot)+len(fRoot))
	buf = append(buf, cRoot...)
	buf = append(buf, fRoot...)
	h := hash256(buf)
	var out [shrimpsN]byte
	copy(out[:], h[:shrimpsN])
	return out
}

// buildPublicKey returns the 32-byte on-chain pubkey layout:
// [PK.seed (16) || combined_root (16)].
func buildPublicKey(pkSeed, cRoot, fRoot []byte) [32]byte {
	combined := combinedRoot(cRoot, fRoot)
	var out [32]byte
	copy(out[:shrimpsN], pkSeed)
	copy(out[shrimpsN:], combined[:])
	return out
}

// splitPubKey parses a 32-byte commitment into (PK.seed, combined_root).
func splitPubKey(pk []byte) (pkSeed, root []byte, ok bool) {
	if len(pk) != pubKeySize {
		return nil, nil, false
	}
	return pk[:shrimpsN], pk[shrimpsN:], true
}

// --- State file -----------------------------------------------------------

func (k *Key) loadOrInit() error {
	body, err := k.io.Read()
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, os.ErrNotExist) {
			return k.persistState()
		}
		return ErrStateCorrupted
	}
	if len(body) != stateFileLen {
		return ErrStateCorrupted
	}
	devCtr := binary.BigEndian.Uint64(body[:8])
	fbCtr := binary.BigEndian.Uint64(body[8:16])
	cachedRoot := body[16:32]
	computed := combinedRoot(k.compactRoot, k.fallbackRoot)
	if !equalBytes(cachedRoot, computed[:]) {
		return ErrStateCorrupted
	}
	k.DeviceCounter = devCtr
	k.FallbackCtr = fbCtr
	return nil
}

func (k *Key) persistState() error {
	if k.io == nil {
		return nil
	}
	buf := make([]byte, stateFileLen)
	binary.BigEndian.PutUint64(buf[:8], k.DeviceCounter)
	binary.BigEndian.PutUint64(buf[8:16], k.FallbackCtr)
	combined := combinedRoot(k.compactRoot, k.fallbackRoot)
	copy(buf[16:32], combined[:])
	return k.io.Write(buf)
}

// --- Slot accounting ------------------------------------------------------

// MaxCounter returns the combined compact + fallback budget used for
// SlotHealth normalization. Compact budget = NDev·NDsig; fallback adds
// one per device (NDev).
func (k *Key) MaxCounter() uint64 {
	return uint64(k.NDev)*uint64(k.NDsig) + uint64(k.NDev)
}

// SlotHealth returns usage proportion in [0, 1].
func (k *Key) SlotHealth() float64 {
	max := k.MaxCounter()
	if max == 0 {
		return 1.0
	}
	used := k.DeviceCounter + k.FallbackCtr
	return float64(used) / float64(max)
}

// --- Signing --------------------------------------------------------------

// Sign produces a Sig. Compact path is preferred; after its budget
// (NDev·NDsig) is spent the signer silently switches to the fallback
// path. Both are cryptographically stateless (SPHINCS+), so counters
// are pure accounting — they drive wallet rotation triggers but do not
// gate crypto validity. ctx is checked after the mutex is acquired;
// the inner SPHINCS+ sign is bounded and uncancellable past that point.
//
// Persistence: we increment the counter in memory, persist it, and
// only then call the SPHINCS+ sign. Crash between persist and return =
// one wasted "slot" accounting unit; no security impact.
func (k *Key) Sign(ctx context.Context, msg []byte) (*Sig, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if k.io != nil {
		if err := k.reloadCounters(); err != nil {
			return nil, err
		}
	}

	if k.DeviceCounter < uint64(k.NDev)*uint64(k.NDsig) {
		return k.signCompact(msg)
	}
	if k.FallbackCtr < uint64(k.NDev) {
		return k.signFallback(msg)
	}
	return nil, ErrCounterExhausted
}

func (k *Key) reloadCounters() error {
	body, err := k.io.Read()
	if err != nil {
		return ErrStateCorrupted
	}
	if len(body) != stateFileLen {
		return ErrStateCorrupted
	}
	k.DeviceCounter = binary.BigEndian.Uint64(body[:8])
	k.FallbackCtr = binary.BigEndian.Uint64(body[8:16])
	return nil
}

func (k *Key) signCompact(msg []byte) (*Sig, error) {
	used := k.DeviceCounter
	k.DeviceCounter = used + 1
	if err := k.persistState(); err != nil {
		k.DeviceCounter = used
		return nil, fmt.Errorf("shrimps persist: %w", err)
	}
	compRoot := k.PublicKey[shrimpsN:]
	spsig, err := k.compactSP.Sign(k.hp, k.skCompact, k.skPRFCompact, nil, msg, compRoot)
	if err != nil {
		return nil, fmt.Errorf("shrimps compact sign: %w", err)
	}
	return k.assembleSig(false, used, spsig, k.fallbackRoot), nil
}

func (k *Key) signFallback(msg []byte) (*Sig, error) {
	used := k.FallbackCtr
	k.FallbackCtr = used + 1
	if err := k.persistState(); err != nil {
		k.FallbackCtr = used
		return nil, fmt.Errorf("shrimps persist: %w", err)
	}
	compRoot := k.PublicKey[shrimpsN:]
	spsig, err := k.fallbackSP.Sign(k.hp, k.skFallback, k.skPRFFallback, nil, msg, compRoot)
	if err != nil {
		return nil, fmt.Errorf("shrimps fallback sign: %w", err)
	}
	return k.assembleSig(true, used, spsig, k.compactRoot), nil
}

// assembleSig builds the thread-literal body [spsig || pk_sibling].
// UsesFallback and counter are caller-visible metadata; neither appears
// on the wire.
func (k *Key) assembleSig(usesFallback bool, counter uint64, spsig, sibling []byte) *Sig {
	body := make([]byte, 0, len(spsig)+shrimpsN)
	body = append(body, spsig...)
	body = append(body, sibling...)
	return &Sig{
		UsesFallback:  usesFallback,
		DeviceCounter: counter,
		Body:          body,
	}
}

// --- Verification ---------------------------------------------------------

// Verify verifies a Sig against the 32-byte on-chain commitment using
// paper SPHINCS+ parameters (spec/). This is the consensus-layer entry
// point — parameters are fixed so that all nodes reach the same
// verdict.
func Verify(commitment [32]byte, msg []byte, sig *Sig) bool {
	return verifyWithParams(commitment, msg, sig,
		compactSPHINCS(), fallbackSPHINCS())
}

// verifyWithParams is the workhorse verifier. Tests use paper params;
// production goes through Verify.
//
// Dispatch is by body length: the two overhead-only tails make compact
// (compactSP.SigSize()+16) and fallback (fallbackSP.SigSize()+16) sizes
// disjoint at every supported parameter pair. The active pk is
// recovered via SPHINCS+.PKFromSig bound to the SHRIMPS composite root
// (same technique as SHRINCS §B.3); the composite-root equality check
// then validates the SHRIMPS pubkey binding.
func verifyWithParams(
	commitment [32]byte, msg []byte, sig *Sig,
	compactSP, fallbackSP sphincs.SPHINCSParams,
) bool {
	if sig == nil {
		return false
	}
	pkSeed, root, ok := splitPubKey(commitment[:])
	if !ok {
		return false
	}
	hp := &hash.Params{N: shrimpsN, PKSeed: pkSeed}
	body := sig.Body

	compactLen := compactSP.SigSize() + shrimpsN
	fallbackLen := fallbackSP.SigSize() + shrimpsN
	switch len(body) {
	case compactLen:
		return verifyPath(hp, root, msg, body, compactSP, false)
	case fallbackLen:
		return verifyPath(hp, root, msg, body, fallbackSP, true)
	default:
		return false
	}
}

// verifyPath parses (spsig || pk_sibling), recovers the active pk via
// SPHINCS+.PKFromSig bound to the SHRIMPS composite root, and checks
// the composite-root binding. `fallback` selects the pair ordering
// inside combinedRoot: compact binds H(active || sibling) because the
// compact root is pk_1 in the commitment; fallback binds H(sibling ||
// active) with pk_fallback as pk_2.
func verifyPath(hp *hash.Params, root, msg, body []byte, sp sphincs.SPHINCSParams, fallback bool) bool {
	spsig := body[:len(body)-shrimpsN]
	sibling := body[len(body)-shrimpsN:]

	cand, err := sp.PKFromSig(hp, msg, spsig, root)
	if err != nil {
		return false
	}
	var combined [shrimpsN]byte
	if fallback {
		combined = combinedRoot(sibling, cand)
	} else {
		combined = combinedRoot(cand, sibling)
	}
	return equalBytes(root, combined[:])
}

// --- Wire serialization helpers -------------------------------------------

// SerializeSig frames the Sig struct for transport:
//
//	[1-byte uses_fallback][8-byte device_counter BE]
//	[4-byte body_len BE][body=spsig||pk_sibling]
//
// UsesFallback and DeviceCounter are carried in the outer frame as
// caller-visible accounting. They are not bound into the signature and
// do NOT affect verification — Verify reads exclusively from Body.
func SerializeSig(s *Sig) []byte {
	buf := make([]byte, 0, 1+8+4+len(s.Body))
	if s.UsesFallback {
		buf = append(buf, 1)
	} else {
		buf = append(buf, 0)
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], s.DeviceCounter)
	buf = append(buf, tmp[:]...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s.Body)))
	buf = append(buf, l[:]...)
	buf = append(buf, s.Body...)
	return buf
}

// DeserializeSig parses SerializeSig output.
func DeserializeSig(b []byte) (*Sig, error) {
	if len(b) < 1+8+4 {
		return nil, errors.New("shrimps sig: too short")
	}
	s := &Sig{UsesFallback: b[0] == 1}
	off := 1
	s.DeviceCounter = binary.BigEndian.Uint64(b[off : off+8])
	off += 8
	n := binary.BigEndian.Uint32(b[off : off+4])
	off += 4
	if off+int(n) != len(b) {
		return nil, errors.New("shrimps sig: truncated or trailing bytes")
	}
	s.Body = make([]byte, n)
	copy(s.Body, b[off:off+int(n)])
	return s, nil
}

// --- small helpers --------------------------------------------------------

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
