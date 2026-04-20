// SHRINCS wrapper: single-device stateful unbalanced-XMSS primary path +
// stateless SPHINCS+ (W+C P+FP) fallback. Per Kudinov & Nick,
// "Hash-based Signature Schemes for Bitcoin" (IACR eprint 2025/2203)
// §B.3 + blog.blockstream.com/shrincs, parameterized per spec/.
//
// Key structure:
//
//	         SHRINCS_pk (32 B, on-chain)
//	       = PK.seed (16 B) || H(pk_stateful || pk_stateless) (16 B)
//	    _________|__________
//	   /                    \
//	 pk_stateful (16 B)   pk_stateless (16 B)
//	 unbalanced-XMSS      SPHINCS+ (W+C P+FP)
//	 WOTS+C leaves        q_s = 2^40-ish fallback
//
// On-wire signature layout (two variants, length-dispatched per paper
// §B.3 `min(stateful, sl) + 16` rule — the signer MUST fall back to
// stateless whenever the stateful sig would not be strictly smaller, so
// the verifier can safely tell them apart by body length alone):
//
//	Stateful:
//	  [UXMSS signature bytes]       ← WOTS+C sig + auth path (size is q-dependent)
//	  [16 B pk_stateless sibling]
//
//	  Body size = 292 + AuthPathLen(q)·16 + 16. Verifier derives q from
//	  (bodyLen - 292 - 16) / 16 − 1; ADRS Tree-index 0 at layer 0 is
//	  fixed (no per-key tree_height needed on the wire because paper's
//	  fallback rule bounds q well below any practical NumLeaves).
//
//	Stateless:
//	  [SPHINCS+ signature bytes]
//	  [16 B pk_stateful sibling]
//
//	  Body size = sp.SigSize() + 16 — the dispatch threshold.
//
// Per paper §B.3, the stateless wire carries only the sibling pk; the
// verifier recovers pk_stateless via SPHINCS+.PKFromSig by binding the
// SHRINCS composite root into H_msg (so signer and verifier produce the
// same digest) and reading back the hypertree top root. The composite
// binding check `H(pk_stateful_sibling || pk_stateless_cand) == root`
// then validates the full SHRINCS pubkey. This mirrors the Blockstream
// SHRINCS Simplicity verifier, which passes the composite root as the
// SPHINCS+ PK.root input.
//
// State-file layout:
//
//	[8 B q BE]                 ← next leaf index to use
//	[16 B stateful_root]       ← cached UXMSS root for fast load
//	[16 B stateless_root]      ← cached SPHINCS+ root for fast load
//
// Parameter choices:
//   - WOTS+C uses m=9, z=0, S=135, rBits=32 per paper §B.3 — ℓ=18
//     chains = len1 = m·8/log₂w. Signature is 18·16 + 4 counter = 292 B.
//     S=135 is the centered target where ν is maximal
//     (log₂(1/p_ν) ≈ 5.6), so counter grinding converges in ~50 tries on
//     average.
//   - UXMSS tree height is fixed consensus-wide via TreeHeight.
//   - SPHINCS+ fallback: paper-canonical (H=40, D=5, K=11, ALog2=14,
//     w=256) per spec/.
//
// Stateful vs. restored key types:
//
//	StatefulKey is the primary single-device holder. It drives both the
//	UXMSS stateful path and the SPHINCS+ fallback, persisting a counter
//	between calls.
//
//	RestoredKey is what a device gets after recovering from a mnemonic
//	without trusted state. It cannot sign via the UXMSS path — that's
//	compile-enforced, not a runtime check, because a RestoredKey exposes
//	no Sign entrypoint that would reach signStateful. This is stricter
//	than the paper's `state ≠ LOST` predicate, and intentionally so.

package shrincs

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
	"github.com/andrepatta/hashsig/go/xmss"
)

var (
	// ErrCounterExhausted is returned when no signing slot is available
	// on either the stateful or stateless path.
	ErrCounterExhausted = errors.New("shrincs: all signing slots exhausted")
	// ErrStateCorrupted is returned when the persisted state blob fails
	// the CRC trailer check or the cached-root integrity check, or when
	// it has an unexpected length.
	ErrStateCorrupted = errors.New("shrincs: state file missing or corrupted")
)

// Sub-root / pk-seed size at NIST L1 (n = 16).
const shrincsN = 16

// statelessCounter is the sentinel stored in Sig.Counter for signatures
// emitted via the fallback path. Chosen as MaxUint64 because it's >=
// any achievable UXMSS leaf index.
const statelessCounter uint64 = ^uint64(0)

// TreeHeight is the consensus-fixed UXMSS tree height. Matches the
// useful slot window under paper §B.3's min-rule:
//
//	stateless body   = fallbackSPHINCS.SigSize() + 16 = 4052 B
//	stateful body(q) = 292 + 16·(q+1) + 16 = 308 + 16·(q+1)
//
// stateful is strictly smaller than stateless while q ≤ 232; at q = 233
// the signer falls back to stateless under the min-rule. The smallest
// power-of-two NumLeaves ≥ 233 is 256 = 2^8, so TreeHeight = 8 is the
// tight bound — no unreachable stateful slots above the min-rule
// crossover. Fixing TreeHeight consensus-wide lets the verifier
// reconstruct UXMSS ADRS without a wire field.
const TreeHeight uint8 = 8

// NumLeaves = 1 << TreeHeight.
const NumLeaves = 1 << TreeHeight

// PublicKey layout: [16-byte PKSeed][16-byte combined-root commitment].
// PKSeed is the public-parameter P feeding every tweakable hash call
// in SPHINCS+/XMSS/WOTS. The verifier MUST use the signer's PKSeed to
// reproduce the same hash evaluations; attaching it to the pubkey is
// the standard FIPS-205 / SPHINCS+ convention.
const pubKeySize = 2 * shrincsN

const stateFileLen = 8 + shrincsN + shrincsN // 40

// keyCore holds the derived crypto material + cached roots shared by
// StatefulKey and RestoredKey. Not exported — callers only interact
// with the typed key structs above.
type keyCore struct {
	seed          [32]byte
	publicKey     []byte // 16-byte PKSeed || 16-byte combinedRoot
	statefulRoot  []byte
	statelessRoot []byte

	hp        *hash.Params
	uxmss     xmss.UXMSSParams
	sphincs   sphincs.SPHINCSParams
	skSeedStf []byte
	skSeedStl []byte
	skPRFStl  []byte
}

// StatefulKey is the primary single-device PQ signing key combining an
// unbalanced-XMSS primary and a SPHINCS+ stateless fallback. Driver for
// both signing paths; persists an advancing counter through StateIO.
type StatefulKey struct {
	// Exposed for diagnostics / round-trip tests.
	Seed       [32]byte
	PublicKey  []byte // 16 bytes; H(stateful_root || stateless_root)
	Counter    uint64 // UXMSS next-to-use leaf index
	TreeHeight uint8  // NumLeaves = 1 << TreeHeight

	core keyCore

	// io persists state between signs. Nil = no persistence (in-memory
	// key only).
	io state.StateIO

	mu sync.Mutex
}

// RestoredKey is a seed-rebuilt key that has no trusted state to drive
// the stateful path. It holds identical public key material to its
// originating StatefulKey — so sigs verify under the same pubkey — but
// its Sign entrypoint routes exclusively to the stateless SPHINCS+
// fallback. Trying to reach the stateful path from a RestoredKey is a
// compile error, not a runtime check.
type RestoredKey struct {
	// Exposed for diagnostics / round-trip tests.
	Seed      [32]byte
	PublicKey []byte // identical to a StatefulKey from the same seed

	core keyCore
}

// Sig carries the wire form plus the UXMSS counter when the stateful
// path was used. Counter carries the UXMSS leaf index for stateful sigs
// and statelessCounter (MaxUint64) for stateless sigs — it lives in the
// outer SerializeSig frame, not in Body, so it's the Sig-struct-level
// discriminator.
type Sig struct {
	Counter uint64
	Body    []byte // wire bytes of the SHRINCS signature body (no tag)
}

// IsStateful reports whether this signature was produced via the
// stateful UXMSS path. Uses the outer-frame Counter sentinel (stateless
// sigs carry statelessCounter); avoids dispatching on Body length alone
// because that requires the fallback SPHINCS+ params.
func (s *Sig) IsStateful() bool {
	return s != nil && s.Counter != statelessCounter
}

// --- Parameterization -----------------------------------------------------

// fallbackSPHINCS returns the paper-canonical SPHINCS+ (W+C P+FP)
// parameters for the stateless fallback — the q_s=2^40 bold W+C P+FP
// row in paper Table 1: (H=40, D=5, K=11, ALog2=14, w=256, S=2040,
// MMax=118).
func fallbackSPHINCS() sphincs.SPHINCSParams {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 256, 0, 2040, 32)
	if err != nil {
		panic(fmt.Sprintf("shrincs fallback: bad WOTS+C params: %v", err))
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

// shrincsWOTSPlusC returns the WOTS+C parameter set for UXMSS leaves.
func shrincsWOTSPlusC() wotsc.WOTSParams {
	wp, err := wotsc.NewWOTSPlusCParams(16, 9, 16, 0, 135, 32)
	if err != nil {
		panic(fmt.Sprintf("shrincs: bad WOTS+C params: %v", err))
	}
	return wp
}

// sigHashN hashes input with SHA-256 and truncates to n bytes. Used for
// signature-internal seed derivation and sighash→digest shrinking. The
// paper's tweakable-hash convention is SHA-256 (§2); truncation is fine
// since inputs are domain-separated.
func sigHashN(input []byte, n int) []byte {
	h := sha256.Sum256(input)
	out := make([]byte, n)
	copy(out, h[:])
	return out
}

// hash256 is double-SHA256 as used inside the SHRINCS commitment, not
// the Bitcoin chain-layer hash. Pulled inline so this package does not
// depend on any Bitcoin-layer code.
func hash256(data []byte) [32]byte {
	first := sha256.Sum256(data)
	return sha256.Sum256(first[:])
}

// deriveMaterial expands Seed into the seeds feeding UXMSS, SPHINCS+,
// and the SPHINCS+ PRFmsg. Paper-convention SHA-256 truncation.
func deriveMaterial(seed [32]byte) (pkSeed, skStf, skStl, skPRFStl []byte) {
	pkSeed = sigHashN(append(seed[:], []byte("hashsig-shrincs-pkseed")...), shrincsN)
	skStf = sigHashN(append(seed[:], []byte("hashsig-shrincs-stateful-seed")...), shrincsN)
	skStl = sigHashN(append(seed[:], []byte("hashsig-shrincs-stateless-seed")...), shrincsN)
	skPRFStl = sigHashN(append(seed[:], []byte("hashsig-shrincs-stateless-prf")...), shrincsN)
	return
}

// --- Key construction -----------------------------------------------------

// NewStatefulKey derives a single-device stateful SHRINCS key from a
// 32-byte seed using paper SPHINCS+ parameters for the stateless
// fallback. UXMSS tree height is fixed consensus-wide (see TreeHeight).
// Eager keygen: fallback hypertree (h=40, d=5, w=256) dominates — expect
// a few seconds at paper params. ctx is checked between the stateful
// and stateless keygen passes so a shutdown mid-construction returns
// ctx.Err() instead of running the full hypertree to completion.
//
// io persists state between signs (counter + cached roots). Pass nil to
// run without persistence (in-memory only). Most callers should use
// NewFileIO(path) for filesystem persistence.
func NewStatefulKey(ctx context.Context, seed [32]byte, io state.StateIO) (*StatefulKey, error) {
	return newStatefulKeyWithParams(ctx, seed, io, shrincsWOTSPlusC(), fallbackSPHINCS())
}

// Restore rebuilds a seed-only key with no trusted state. Sign() on a
// RestoredKey always hits the stateless SPHINCS+ path — the UXMSS
// primary is unreachable because there is no Sign entrypoint that
// reaches it from this type. Use this on devices recovering from a
// mnemonic where the on-disk counter cannot be trusted.
func Restore(ctx context.Context, seed [32]byte) (*RestoredKey, error) {
	core, err := buildCore(ctx, seed, shrincsWOTSPlusC(), fallbackSPHINCS())
	if err != nil {
		return nil, err
	}
	return &RestoredKey{
		Seed:      seed,
		PublicKey: core.publicKey,
		core:      core,
	}, nil
}

// buildCore derives the shared key material for either key type.
// `uxWOTSC` is the WOTS+C parameter set used at UXMSS leaves; `sp`
// is the stateless-fallback SPHINCS+ instance. Both are parameters
// so alternate configurations (e.g. SHRINCS-L, `liquid.go`) can swap
// in different primitives without duplicating the derivation glue.
func buildCore(ctx context.Context, seed [32]byte, uxWOTSC wotsc.WOTSParams, sp sphincs.SPHINCSParams) (keyCore, error) {
	if err := ctx.Err(); err != nil {
		return keyCore{}, err
	}
	pkSeed, skStf, skStl, skPRFStl := deriveMaterial(seed)
	hp := &hash.Params{N: shrincsN, PKSeed: pkSeed}
	uxParams := xmss.UXMSSParams{
		NumLeaves: NumLeaves,
		WOTS:      uxWOTSC,
	}

	// Build sub-roots eagerly. At paper params the fallback hypertree
	// keygen dominates construction time; callers that want lazy
	// stateless keygen should wrap this constructor.
	var base hash.ADRS
	base.SetLayer(0)
	base.SetTree(0)
	stfRoot, err := uxParams.GenPK(hp, skStf, base)
	if err != nil {
		return keyCore{}, fmt.Errorf("shrincs: stateful keygen: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return keyCore{}, err
	}
	stlRoot, err := sp.GenPK(hp, skStl)
	if err != nil {
		return keyCore{}, fmt.Errorf("shrincs: stateless keygen: %w", err)
	}
	return keyCore{
		seed:          seed,
		publicKey:     buildPublicKey(pkSeed, stfRoot, stlRoot),
		statefulRoot:  stfRoot,
		statelessRoot: stlRoot,
		hp:            hp,
		uxmss:         uxParams,
		sphincs:       sp,
		skSeedStf:     skStf,
		skSeedStl:     skStl,
		skPRFStl:      skPRFStl,
	}, nil
}

// newStatefulKeyWithParams is the workhorse constructor. `uxWOTSC` is
// the WOTS+C parameter set used at UXMSS leaves; `sp` describes the
// SPHINCS+ fallback geometry. Liquid passes liquidWOTSPlusC /
// liquidFallbackSPHINCS.
func newStatefulKeyWithParams(ctx context.Context, seed [32]byte, io state.StateIO, uxWOTSC wotsc.WOTSParams, sp sphincs.SPHINCSParams) (*StatefulKey, error) {
	core, err := buildCore(ctx, seed, uxWOTSC, sp)
	if err != nil {
		return nil, err
	}
	k := &StatefulKey{
		Seed:       seed,
		PublicKey:  core.publicKey,
		TreeHeight: TreeHeight,
		core:       core,
		io:         io,
	}
	if io != nil {
		if err := k.loadOrInit(); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// combinedRoot returns H(stateful_root || stateless_root) — the second
// half of the public key.
func combinedRoot(stfRoot, stlRoot []byte) []byte {
	buf := make([]byte, 0, len(stfRoot)+len(stlRoot))
	buf = append(buf, stfRoot...)
	buf = append(buf, stlRoot...)
	h := hash256(buf)
	return h[:shrincsN]
}

// buildPublicKey returns [PKSeed (16 B) || combinedRoot (16 B)] — the
// 32-byte SHRINCS pubkey.
func buildPublicKey(pkSeed, stfRoot, stlRoot []byte) []byte {
	out := make([]byte, pubKeySize)
	copy(out[:shrincsN], pkSeed)
	copy(out[shrincsN:], combinedRoot(stfRoot, stlRoot))
	return out
}

// splitPublicKey returns (pkSeed, combinedRoot) parsed from a 32-byte
// SHRINCS pubkey. Returns false if the pubkey is the wrong length.
func splitPublicKey(pk []byte) (pkSeed, root []byte, ok bool) {
	if len(pk) != pubKeySize {
		return nil, nil, false
	}
	return pk[:shrincsN], pk[shrincsN:], true
}

// --- State file -----------------------------------------------------------

func (k *StatefulKey) loadOrInit() error {
	body, err := k.io.Read()
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, os.ErrNotExist) {
			// Fresh key: persist counter=0 with the cached roots.
			return k.persistState(0)
		}
		return ErrStateCorrupted
	}
	if len(body) != stateFileLen {
		return ErrStateCorrupted
	}
	k.Counter = binary.BigEndian.Uint64(body[:8])
	// Reject mismatched cached roots — signals a seed mismatch or a
	// corrupted file.
	statedStf := body[8 : 8+shrincsN]
	statedStl := body[8+shrincsN : 8+2*shrincsN]
	if !equalBytes(statedStf, k.core.statefulRoot) || !equalBytes(statedStl, k.core.statelessRoot) {
		return ErrStateCorrupted
	}
	return nil
}

func (k *StatefulKey) persistState(counter uint64) error {
	if k.io == nil {
		return nil
	}
	buf := make([]byte, stateFileLen)
	binary.BigEndian.PutUint64(buf[:8], counter)
	copy(buf[8:8+shrincsN], k.core.statefulRoot)
	copy(buf[8+shrincsN:8+2*shrincsN], k.core.statelessRoot)
	return k.io.Write(buf)
}

// --- Slot accounting ------------------------------------------------------

// NumSlots returns the total number of UXMSS leaves = 1 << TreeHeight.
func (k *StatefulKey) NumSlots() uint64 { return uint64(1) << k.TreeHeight }

// MaxCounter returns the last usable UXMSS leaf index.
func (k *StatefulKey) MaxCounter() uint64 {
	n := k.NumSlots()
	if n == 0 {
		return 0
	}
	return n - 1
}

// SlotHealth returns (Counter / NumSlots) — 0 for a fresh key, 1 when
// exhausted.
func (k *StatefulKey) SlotHealth() float64 {
	n := k.NumSlots()
	if n == 0 {
		return 1.0
	}
	return float64(k.Counter) / float64(n)
}

// --- Signing --------------------------------------------------------------

// Sign produces a Sig for msg. The stateful path is tried first; if
// slots are exhausted the signer silently falls back to the stateless
// SPHINCS+ path. ctx is checked after the mutex is acquired and again
// before persist; the stateful UXMSS / stateless SPHINCS+ inner sign
// is bounded and uncancellable past that point.
//
// Persistence order (stateful path):
//
//  1. reload state from disk   (catches concurrent writers / crashes)
//  2. bump counter on disk     (persist-before-sign)
//  3. compute signature        (safe: if we crash here, the slot is
//     already "used" on disk and will not be
//     reused — the worst case is one wasted
//     slot, never a reused slot)
func (k *StatefulKey) Sign(ctx context.Context, msg []byte) (*Sig, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if k.io != nil {
		if err := k.reloadCounter(); err != nil {
			return nil, err
		}
	}

	// Paper §B.3 rule: emit stateful only when its body will be strictly
	// smaller than the stateless body. Otherwise fall back to stateless
	// even if UXMSS slots remain — this keeps wire sizes range-disjoint
	// so the verifier can dispatch on length alone (no tag byte).
	if k.Counter < k.NumSlots() && k.StatefulBodyLen(k.Counter) < k.StatelessBodyLen() {
		return k.signStateful(msg)
	}
	return k.signStateless(msg)
}

// Sign for a RestoredKey always routes to the stateless fallback. This
// is compile-time enforcement: the type has no stateful path to reach.
func (k *RestoredKey) Sign(ctx context.Context, msg []byte) (*Sig, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return signStatelessCore(&k.core, msg)
}

// StatefulBodyLen returns the Body size of a stateful sig at leaf q.
// = WOTS+C sig (292) + UXMSS auth path (AuthPathLen(q)·N) + sibling (N).
// Exposed so KATs and cross-language ports can diff the min-rule
// dispatch boundary in isolation.
func (k *StatefulKey) StatefulBodyLen(q uint64) int {
	return k.core.uxmss.SigSize(int(q)) + shrincsN
}

// StatelessBodyLen returns the Body size of a fallback sig.
// = SPHINCS+ sig size + sibling pk (N). Paper §B.3: single sibling pk;
// active pk is recovered by SPHINCS+.PKFromSig at verify time.
func (k *StatefulKey) StatelessBodyLen() int {
	return k.core.sphincs.SigSize() + shrincsN
}

func (k *StatefulKey) reloadCounter() error {
	body, err := k.io.Read()
	if err != nil {
		return ErrStateCorrupted
	}
	if len(body) != stateFileLen {
		return ErrStateCorrupted
	}
	k.Counter = binary.BigEndian.Uint64(body[:8])
	return nil
}

// signStateful signs msg at UXMSS leaf q = k.Counter, persisting q+1
// BEFORE computing the signature.
func (k *StatefulKey) signStateful(msg []byte) (*Sig, error) {
	q := k.Counter
	// Persist the next-counter first. Any crash between here and the
	// signature result wastes one slot but never reuses.
	if err := k.persistState(q + 1); err != nil {
		return nil, fmt.Errorf("shrincs persist: %w", err)
	}
	k.Counter = q + 1

	// UXMSS WOTS+C signs an M-byte payload (9 B at the paper params);
	// hash caller's msg down to match. SHA-256 truncation (TCR at the
	// needed width) since `msg` is already a domain-separated sighash
	// digest.
	digest := sigHashN(msg, k.core.uxmss.WOTS.M)
	var base hash.ADRS
	base.SetLayer(0)
	base.SetTree(0)
	uxsig, err := k.core.uxmss.Sign(k.core.hp, k.core.skSeedStf, digest, int(q), base)
	if err != nil {
		return nil, fmt.Errorf("shrincs uxmss sign: %w", err)
	}

	// Wire: uxmss_sig || pk_stateless_sibling. No tag / tree_height / q
	// on the wire — verifier dispatches by length and derives q from
	// the UXMSS auth-path size (paper §B.3 framing).
	out := make([]byte, 0, len(uxsig)+shrincsN)
	out = append(out, uxsig...)
	out = append(out, k.core.statelessRoot...)

	return &Sig{Counter: q, Body: out}, nil
}

// signStatelessCore is the shared stateless-path implementation used by
// both StatefulKey (on fallback) and RestoredKey (always). Binds the
// SHRINCS composite root (second half of the 32-byte SHRINCS pubkey)
// into SPHINCS+ H_msg so the verifier can recover pk_stateless via
// SPHINCS+.PKFromSig without the active pk on the wire (paper §B.3).
// opt is empty; outer grinding lives inside sphincs.Sign per paper §11.
func signStatelessCore(core *keyCore, msg []byte) (*Sig, error) {
	compRoot := core.publicKey[shrincsN:]
	spsig, err := core.sphincs.Sign(core.hp, core.skSeedStl, core.skPRFStl, nil, msg, compRoot)
	if err != nil {
		return nil, ErrCounterExhausted
	}
	out := make([]byte, 0, len(spsig)+shrincsN)
	out = append(out, spsig...)
	out = append(out, core.statefulRoot...)
	return &Sig{Counter: statelessCounter, Body: out}, nil
}

func (k *StatefulKey) signStateless(msg []byte) (*Sig, error) {
	return signStatelessCore(&k.core, msg)
}

// --- Verification ---------------------------------------------------------

// Verify verifies a Sig over msg under the 32-byte pubKey = (PKSeed ||
// H(pk_stateful || pk_stateless)). Uses paper SPHINCS+ parameters —
// this is the consensus-layer entry point so the fallback geometry is
// fixed across all nodes.
func Verify(pubKey []byte, msg []byte, sig *Sig) bool {
	return verifyWithParams(pubKey, msg, sig, shrincsWOTSPlusC(), fallbackSPHINCS())
}

// verifyWithParams is the workhorse verifier; `uxWOTSC` is the WOTS+C
// parameter set used at UXMSS leaves and `sp` the fallback SPHINCS+
// geometry. Production goes through Verify (which injects the shipped
// defaults). The Liquid entrypoint injects liquidWOTSPlusC /
// liquidFallbackSPHINCS.
//
// Dispatch rule: the signer enforces paper §B.3's `min(stateful, sl)`
// so stateful sigs are always strictly smaller than the fixed stateless
// body size. len(body) therefore uniquely identifies the path.
func verifyWithParams(pubKey []byte, msg []byte, sig *Sig, uxWOTSC wotsc.WOTSParams, sp sphincs.SPHINCSParams) bool {
	if sig == nil {
		return false
	}
	pkSeed, root, ok := splitPublicKey(pubKey)
	if !ok {
		return false
	}
	hp := &hash.Params{N: shrincsN, PKSeed: pkSeed}
	body := sig.Body
	statelessLen := sp.SigSize() + shrincsN
	switch {
	case len(body) == statelessLen:
		return verifyStateless(hp, root, msg, body, sp)
	case len(body) < statelessLen:
		return verifyStateful(hp, root, msg, body, uxWOTSC)
	default:
		// Oversized body: the paper's min-rule forbids stateful sigs
		// this large, and stateless is a fixed size — reject.
		return false
	}
}

// verifyStateful parses (uxmss_sig || pk_stateless_sibling), derives q
// from the UXMSS auth-path length, and recomputes the candidate combined
// root to compare against `root`. `uxWOTSC` must match the WOTS+C the
// signer used at UXMSS leaves.
func verifyStateful(hp *hash.Params, root []byte, msg, body []byte, uxWOTSC wotsc.WOTSParams) bool {
	wotsLen := uxWOTSC.SigSize() // 292 B at on-chain params; 1028 B at SHRINCS-L
	// Minimum stateful body: WOTS+C sig + 1 auth node (q=0) + sibling.
	if len(body) < wotsLen+2*shrincsN {
		return false
	}
	uxsig := body[:len(body)-shrincsN]
	sibling := body[len(body)-shrincsN:]

	// Derive q from |auth path|. Auth path length (bytes) = |uxsig| − |WOTS+C|.
	authBytes := len(uxsig) - wotsLen
	if authBytes <= 0 || authBytes%shrincsN != 0 {
		return false
	}
	authLen := authBytes / shrincsN
	// Our UXMSS layout has AuthPathLen(q) = q+1 for q < NumLeaves-2, and
	// = NumLeaves-1 at the two top leaves. The paper's min-rule caps q
	// well below NumLeaves-2, so `authLen = q + 1` holds unambiguously.
	q := authLen - 1

	// NumLeaves is fixed consensus-wide — spine-hash ADRS depend on it,
	// so the verifier MUST use the same value as the signer.
	uxParams := xmss.UXMSSParams{
		NumLeaves: NumLeaves,
		WOTS:      uxWOTSC,
	}
	if q >= uxParams.NumLeaves-2 {
		// Paper's min-rule should have prevented this; reject defensively.
		return false
	}
	if len(uxsig) != uxParams.SigSize(q) {
		return false
	}
	digest := sigHashN(msg, uxParams.WOTS.M)
	var base hash.ADRS
	base.SetLayer(0)
	base.SetTree(0)
	cand, err := uxParams.PKFromSig(hp, digest, q, uxsig, base)
	if err != nil {
		return false
	}
	return equalBytes(root, combinedRoot(cand, sibling))
}

// verifyStateless parses (sphincs_sig || pk_stateful_sibling), recovers
// the candidate pk_stateless via SPHINCS+.PKFromSig bound to the SHRINCS
// composite root, and confirms the combined-root binding. Length is
// guaranteed by the dispatcher to equal sp.SigSize() + N.
func verifyStateless(hp *hash.Params, root []byte, msg, body []byte, sp sphincs.SPHINCSParams) bool {
	if len(body) != sp.SigSize()+shrincsN {
		return false
	}
	spsig := body[:len(body)-shrincsN]
	sibling := body[len(body)-shrincsN:]

	cand, err := sp.PKFromSig(hp, msg, spsig, root)
	if err != nil {
		return false
	}
	return equalBytes(root, combinedRoot(sibling, cand))
}

// --- Wire serialization helpers -------------------------------------------

// SerializeSig writes counter_be || sig_len_be || body_bytes.
func SerializeSig(s *Sig) []byte {
	buf := make([]byte, 12+len(s.Body))
	binary.BigEndian.PutUint64(buf[:8], s.Counter)
	binary.BigEndian.PutUint32(buf[8:12], uint32(len(s.Body)))
	copy(buf[12:], s.Body)
	return buf
}

// DeserializeSig parses SerializeSig output.
func DeserializeSig(b []byte) (*Sig, error) {
	if len(b) < 12 {
		return nil, errors.New("shrincs sig: too short")
	}
	counter := binary.BigEndian.Uint64(b[:8])
	n := binary.BigEndian.Uint32(b[8:12])
	if uint32(len(b)-12) < n {
		return nil, errors.New("shrincs sig: truncated")
	}
	sig := make([]byte, n)
	copy(sig, b[12:12+n])
	return &Sig{Counter: counter, Body: sig}, nil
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
