// Package shrimps is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package shrimps implements the SHRIMPS composite signature scheme
// from Kudinov & Nick, "Hash-based Signature Schemes for Bitcoin"
// (IACR eprint 2025/2203, Revision 2025-12-05). A single public key
// binds two SPHINCS+ (W+C P+FP) instances sharing one PK.seed:
//
//   - a compact instance at q_s = 2^10, small signatures intended for
//     the common-case per-device budget;
//   - a fallback instance at q_s = 2^40, used after the compact
//     budget is exhausted.
//
// Both sub-instances are cryptographically stateless; counters stored
// on disk are pure accounting used to drive wallet-layer rotation
// triggers and paper-faithful per-device / per-signature bookkeeping.
// A verifier dispatches on Body length — compactSP.SigSize()+16 and
// fallbackSP.SigSize()+16 are disjoint at every supported parameter
// pair, so no wire tag is needed (Delving thread 2355: "a SPHINCS+
// signature from the selected instance plus the sibling instance's
// public key, 16 bytes overhead").
//
// # Single use per pk — wallet-layer discipline
//
// The compact-path size advantage vs the stateless fallback (~2.5 KB
// vs ~4 KB at paper params) is dimensioned around each SHRIMPS pk
// being signed a single time on-chain. A wallet that reuses the same
// pk across multiple inputs pays full compact-sig bytes per input
// rather than amortizing a pk-setup + one sig, so the "savings"
// rhetoric in Delving thread 2355 no longer applies after the first
// signature under a given pk (Conduition, thread 2355).
//
// hashsig's API does NOT enforce single use. `Key.Sign` happily
// produces as many signatures as the compact budget allows, and all
// of them verify under the same pk. The single-use discipline is a
// wallet-layer policy choice — e.g. "rotate to a fresh SHRIMPS pk
// after every on-chain emission" — that callers can implement by
// burning their current `Key` and constructing a new one on each
// sign. An opt-in `StrictSingleUse` mode on `Key` that returns an
// error on the second Sign call has been considered and deferred.
//
// Parameter set (paper / on-chain):
//
//	N            16 bytes
//	Compact SP+  (H=12, D=1, K=8, ALog2=17, w=16, S=240, MMax=105)
//	Fallback SP+ (H=40, D=5, K=11, ALog2=14, w=256, S=2040, MMax=118)
//	Public key   32 bytes = PK.seed (16) || H(pk_compact || pk_fallback) (16)
//
// See `NewKey` and `Verify` for the entry points.
package shrimps
