// SHRINCS-L: Liquid-optimized SHRINCS parameter set. Proposed by
// olkurbatov (Blockstream Research) in the performance report at:
//
//	github.com/BlockstreamResearch/shrincs-simplicity-verifier
//	    /docs/shrincs_liquid_benchmarks/performance_report.md
//
// Targets Liquid's verification-cost constraints: the primary UXMSS
// WOTS+C uses Winternitz base w=4 (ℓ=64 chains) which enlarges each
// leaf signature but drops the per-chain F-call count, so
// Compr/Byte on the verify side collapses vs the on-chain SHRINCS
// defaults. The fallback SPHINCS+ uses w=16 (ℓ=32) with a larger
// PORS+FP tree (k=6, a=22, t = 6·2^22 = 25 165 824 leaves) for the
// same verify-cost tradeoff.
//
// Reported wall-clock at the report's parameters:
//
//	Stateful signing       3.74 s
//	Stateful verify        0.016 ms
//	Stateless signing      17.97 s
//	Stateless verify       0.074 ms
//	Stateful sig @ q=1     1092 B
//	Stateful sig @ q=100   2676 B
//	Stateless sig          4396 B
//
// The sig-size numbers are reproducible within a byte or two of
// whatever this implementation's wire produces; the report's exact
// values depend on Simplicity witness framing that hashsig does not
// replicate. Verification correctness (sign → verify roundtrip) is
// the hashsig-maintained invariant.

package shrincs

import (
	"context"
	"fmt"

	"github.com/andrepatta/hashsig/go/pors"
	"github.com/andrepatta/hashsig/go/sphincs"
	"github.com/andrepatta/hashsig/go/state"
	"github.com/andrepatta/hashsig/go/wotsc"
)

// liquidWOTSPlusC returns the SHRINCS-L primary UXMSS WOTS+C:
// (n=16, m=16, w=4, z=0, S=140, rBits=32). At w=4 with m=16 the chain
// count ℓ = m·8 / log2(w) = 32·? wait: 16·8 / 2 = 64 chains. S=140 is
// the target digit sum; the expected midpoint at (w=4, ℓ=64) is
// 64·3/2 = 96, so S=140 is well above the midpoint and forces more
// grinding rounds than the on-chain SHRINCS (S=135 at w=16) — the
// report trades grind cost for smaller verify work.
func liquidWOTSPlusC() wotsc.WOTSParams {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 4, 0, 140, 32)
	if err != nil {
		panic(fmt.Sprintf("shrincs liquid primary WOTS+C: %v", err))
	}
	return wp
}

// liquidFallbackSPHINCS returns the SHRINCS-L stateless fallback
// SPHINCS+ (W+C P+FP) with (H=24, D=2, K=6, a=22, w=16, ℓ=32, S=240,
// MMax=178, rBits=32).
//
// The report only publishes "General params: w=4" for the primary; w
// for the fallback is derived from the 4396 B stateless-wire target.
// Trying the three candidate w values (4, 16, 256) back through
// `sig = 2N + (k + m_max)·N + d·(WOTS+C_sig + (h/d)·N)` yields a
// non-integer m_max at w=4 and w=256 but m_max = 178 at w=16, so
// w=16 is the fallback that both (a) satisfies the arithmetic and
// (b) stays within the SPHINCS+ embedded Octopus budget.
func liquidFallbackSPHINCS() sphincs.SPHINCSParams {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		panic(fmt.Sprintf("shrincs liquid fallback WOTS+C: %v", err))
	}
	return sphincs.SPHINCSParams{
		N:     16,
		H:     24,
		D:     2,
		WOTS:  wp,
		PORS:  pors.PORSParams{N: 16, K: 6, ALog2: 22, RBits: 32, MMax: 178},
		RBits: 32,
	}
}

// NewStatefulKeyLiquid constructs a SHRINCS-L single-device stateful
// key. Wire format, composite-root binding, and fallback dispatch are
// identical to `NewStatefulKey` — only the inner primitives change.
// Keygen is expensive at these parameters (a few seconds) and every
// sign rebuilds the PORS+FP tree at t ≈ 25M leaves, so Sign latency
// is on the order of seconds. Callers that need small sign times
// should stick with the on-chain `NewStatefulKey`.
//
// The returned key's `TreeHeight` remains 8 (NumLeaves = 256): the
// SHRINCS-L min-rule breakpoint (where statefulBodyLen(q) stops being
// strictly smaller than statelessBodyLen) falls near q=207 per the
// report, comfortably inside 256. Leaves beyond the breakpoint route
// to the stateless fallback via the same `Sign` dispatch as shipped
// SHRINCS.
func NewStatefulKeyLiquid(ctx context.Context, seed [32]byte, io state.StateIO) (*StatefulKey, error) {
	return newStatefulKeyWithParams(ctx, seed, io, liquidWOTSPlusC(), liquidFallbackSPHINCS())
}
