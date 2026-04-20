// SPHINCS+ (W+C P+FP) — the stateless hash-based signature scheme §11
// of Kudinov & Nick, "Hash-based Signature Schemes for Bitcoin" (IACR
// eprint 2025/2203, Revision 2025-12-05), instantiated with:
//
//   - WOTS+C (§5) at every hypertree layer (one-time signatures)
//   - PORS+FP (§10) at the bottom, replacing FORS as the few-time
//     signature whose root is signed by the hypertree's leaf at τ
//
// Construction:
//
//	           R ── PRFmsg(SK.prf, opt, m, counter)
//	           │
//	           ▼
//	   Hmsg(R, PK.seed, PK.root, m) ── 64-byte digest
//	           │
//	   HashToSubset(digest, h, k, a+log₂k)
//	           │
//	   (τ: hypertree leaf, I = {i_1,…,i_k}: PORS+FP indices)
//	           │
//	           ▼
//	   PORS+FP at ADRS(layer=0, tree=τ):
//	     • sks for indices I
//	     • Octopus auth set ≤ m_max siblings
//	           │
//	           ▼
//	   HT sign of PORS+FP root at hypertree leaf τ:
//	     • D × XMSS(WOTS+C) layers up to PK.root
//
// Signature layout on the wire:
//
//	R (2N bytes) ∥ PORS+FP embedded body ∥ hypertree signature
//
// The outer grinding counter is folded into PRFmsg — it is NOT stored
// in the signature. The verifier reconstructs (τ, indices) from H_msg
// output directly via §10 Algorithm 1, so counter resampling is
// invisible to verify.

package sphincs

import (
	"errors"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/pors"
	"github.com/andrepatta/hashsig/go/wotsc"
)

// SPHINCSParams binds the hypertree and PORS+FP parameterization for a
// SPHINCS+ (W+C P+FP) instance.
//
//   - N:     hash output size in bytes (= PORS.N = WOTS.N)
//   - H:     total hypertree height (must equal PORS tauBits consumed)
//   - D:     hypertree layer count (H/D must be integral)
//   - WOTS:  WOTS+C parameters for every hypertree leaf (RBits > 0)
//   - PORS:  bottom-layer PORS+FP params (N, K, ALog2, MMax, RBits)
//   - RBits: SPHINCS+ grinding counter width in bits (drives R resampling)
type SPHINCSParams struct {
	N     int
	H     int
	D     int
	WOTS  wotsc.WOTSParams
	PORS  pors.PORSParams
	RBits int
}

// Validate checks internal consistency. Cryptographic adequacy of the
// individual parameters is the caller's responsibility (costs.sage).
func (sp SPHINCSParams) Validate() error {
	if sp.N < 1 {
		return errors.New("sphincs+: N must be ≥ 1")
	}
	if sp.N != sp.PORS.N || sp.N != sp.WOTS.N {
		return errors.New("sphincs+: N must match both PORS.N and WOTS.N")
	}
	if sp.H < 1 {
		return errors.New("sphincs+: H must be ≥ 1")
	}
	if sp.D < 1 || sp.H%sp.D != 0 {
		return errors.New("sphincs+: D must divide H")
	}
	if sp.WOTS.RBits == 0 {
		return errors.New("sphincs+: WOTS must be WOTS+C (RBits > 0) for W+C P+FP")
	}
	if sp.RBits < 1 || sp.RBits > 64 {
		return errors.New("sphincs+: RBits must be in [1, 64]")
	}
	// Hash-to-subset must fit in a single H_msg digest.
	if sp.H+sp.PORS.K*sp.PORS.TreeHeight() > hash.HmsgDigestSize*8 {
		return errors.New("sphincs+: H + K·h exceeds Hmsg output bits")
	}
	return sp.PORS.Validate()
}

// HT returns the hypertree parameters derived from this SPHINCS+ config.
func (sp SPHINCSParams) HT() HTParams {
	return HTParams{
		TotalHeight: sp.H,
		LayerHeight: sp.H / sp.D,
		D:           sp.D,
		WOTS:        sp.WOTS,
	}
}

// RSize returns the on-wire byte size of the per-signature randomness R
// per paper §11 / costs.sage: fixed at 2N regardless of hash output size.
func (sp SPHINCSParams) RSize() int { return 2 * sp.N }

// SigSize returns the total on-wire signature size:
// R (2N bytes) + PORS+FP embedded body + hypertree D-layer signature.
func (sp SPHINCSParams) SigSize() int {
	return sp.RSize() + sp.PORS.EmbeddedSigSize() + sp.HT().SigSize()
}

// GenPK returns the SPHINCS+ public root (N bytes). Equals the
// hypertree's top-layer XMSS root.
func (sp SPHINCSParams) GenPK(p *hash.Params, skSeed []byte) ([]byte, error) {
	if err := sp.Validate(); err != nil {
		return nil, err
	}
	return sp.HT().GenPK(p, skSeed)
}

// porsBase returns the ADRS identifying the PORS+FP instance at
// hypertree leaf τ. Layer 0 / tree τ / type later set by PORS+FP.
func (sp SPHINCSParams) porsBase(tau uint64) hash.ADRS {
	var a hash.ADRS
	a.SetLayer(0)
	a.SetTree(tau)
	return a
}

// Sign produces a SPHINCS+ (W+C P+FP) signature over msg. pkRoot must
// be the caller's cached GenPK result — H_msg binds the signature to
// it, so it MUST match what a verifier will supply.
//
// Paper §11 outer grinding: the signer bumps an outer counter, re-derives
// R = PRFmsg(SK.prf, opt, m, counter), re-derives H_msg(R, PK, m), and
// extracts (τ, k distinct PORS+FP indices) from the same digest via
// §10 Algorithm 1. The attempt succeeds when Algorithm 1 yields k
// distinct valid indices AND the Octopus auth set for those indices
// fits under MMax; otherwise the counter bumps and the search retries.
// The winning R is the only randomness on the wire — the counter stays
// inside PRFmsg, and the verifier reproduces (τ, indices) from
// (R, PK.seed, PK.root, m) directly.
//
// `opt` may be empty; it corresponds to the OPT_RAND parameter and is
// mixed into PRFmsg for domain separation / external entropy.
func (sp SPHINCSParams) Sign(p *hash.Params, skSeed, skPRF, opt, msg, pkRoot []byte) ([]byte, error) {
	if err := sp.Validate(); err != nil {
		return nil, err
	}
	if len(pkRoot) != sp.N {
		return nil, errors.New("sphincs+: pkRoot must be N bytes")
	}

	limit := uint64(1) << uint(sp.RBits)
	if sp.RBits == 64 {
		limit = ^uint64(0)
	}
	porsTreeH := sp.PORS.TreeHeight()
	porsT := sp.PORS.TotalLeaves()
	for counter := uint64(0); counter < limit; counter++ {
		r := p.PRFmsgR(skPRF, opt, msg, counter)
		digest := hash.Hmsg(r, p.PKSeed, pkRoot, msg)
		tau, indices, ok := pors.HashToSubset(digest, sp.H, sp.PORS.K, porsTreeH, porsT)
		if !ok {
			continue
		}
		porsBase := sp.porsBase(tau)
		porsBody, err := sp.PORS.SignEmbedded(p, skSeed, indices, porsBase)
		if errors.Is(err, pors.ErrOctopusOverflow) {
			continue
		}
		if err != nil {
			return nil, err
		}
		porsRoot, err := sp.PORS.PKFromSigEmbedded(p, indices, porsBody, porsBase)
		if err != nil {
			return nil, err
		}
		htSig, err := sp.HT().Sign(p, skSeed, porsRoot, tau)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 0, sp.SigSize())
		out = append(out, r...)
		out = append(out, porsBody...)
		out = append(out, htSig...)
		return out, nil
	}
	return nil, errors.New("sphincs+: outer grinding counter space exhausted")
}

// Verify returns true iff sig authenticates msg under pkRoot. Returns
// false on any structural or cryptographic failure; the caller gets no
// error detail so as not to leak verifier state.
func (sp SPHINCSParams) Verify(p *hash.Params, msg, sig, pkRoot []byte) bool {
	cand, err := sp.PKFromSig(p, msg, sig, pkRoot)
	if err != nil {
		return false
	}
	return constantTimeEqual(cand, pkRoot)
}

// PKFromSig recovers the candidate SPHINCS+ hypertree top root from
// (msg, sig) given the `hmsgPK` value the signer bound into H_msg.
// Structural or cryptographic failures return (nil, err).
//
// For plain SPHINCS+ the caller passes its trusted pk_root as `hmsgPK`
// and compares the returned candidate — `Verify` does exactly this. For
// composable schemes like SHRINCS and SHRIMPS, `hmsgPK` is the outer
// composite-root commitment (paper §B.3 Fig 20b); the recovered
// candidate is the hypertree leaf pk (pk_stateless / pk_fallback), and
// the caller performs the final binding check at the outer layer.
// Either way, signer and verifier must pass matching `hmsgPK` values;
// a mismatch falls out as a structural/HT failure.
func (sp SPHINCSParams) PKFromSig(p *hash.Params, msg, sig, hmsgPK []byte) ([]byte, error) {
	if err := sp.Validate(); err != nil {
		return nil, err
	}
	if len(hmsgPK) != sp.N {
		return nil, errors.New("sphincs+: hmsgPK must be N bytes")
	}
	if len(sig) != sp.SigSize() {
		return nil, errors.New("sphincs+: sig wrong length")
	}
	rSize := sp.RSize()
	r := sig[:rSize]
	embSize := sp.PORS.EmbeddedSigSize()
	porsBody := sig[rSize : rSize+embSize]
	htSig := sig[rSize+embSize:]

	digest := hash.Hmsg(r, p.PKSeed, hmsgPK, msg)
	tau, indices, ok := pors.HashToSubset(digest, sp.H, sp.PORS.K, sp.PORS.TreeHeight(), sp.PORS.TotalLeaves())
	if !ok {
		return nil, errors.New("sphincs+: hash-to-subset failed at verify")
	}
	porsBase := sp.porsBase(tau)
	porsRoot, err := sp.PORS.PKFromSigEmbedded(p, indices, porsBody, porsBase)
	if err != nil {
		return nil, err
	}
	return sp.HT().PKFromSig(p, porsRoot, tau, htSig)
}

// constantTimeEqual is bytes.Equal semantically but avoids the obvious
// early-exit timing leak. Not cryptographically critical for SPHINCS+
// verify (the attacker already knows pkRoot), but costs nothing.
func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
