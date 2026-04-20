package pors

import (
	"testing"
	"time"

	"github.com/andrepatta/hashsig/go/internal/hash"
)

// Isolated timings for the hot PORS+FP loop at paper-compact SPHINCS+
// params (t=2^20 PORS leaves).
func TestPaperCompactBuildTimes(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	pkSeed := make([]byte, 16)
	p := &hash.Params{N: 16, PKSeed: pkSeed}
	sk := make([]byte, 16)
	for i := range sk {
		sk[i] = byte(i)
	}
	var base hash.ADRS

	// PORS tree at paper compact: K=8, ALog2=17, t=2^20 balanced.
	pp := PORSParams{N: 16, K: 8, ALog2: 17, RBits: 32, MMax: 105}
	start := time.Now()
	root, _ := pp.buildTree(p, sk, base)
	t.Logf("PORS buildTree (t=%d): %s (root %d B)", pp.TotalLeaves(), time.Since(start), len(root))
}
