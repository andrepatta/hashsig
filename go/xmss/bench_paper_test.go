package xmss

import (
	"testing"
	"time"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/wotsc"
)

// Isolated timings for XMSS keygen at paper-compact SPHINCS+ params
// (hypertree top layer h=12, fallback layer h=8 w=256).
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

	// XMSS at h'=12 (compact hypertree top layer).
	wp, _ := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	xp := XMSSParams{Height: 12, WOTS: wp}
	start := time.Now()
	_, _ = xp.GenPK(p, sk, base)
	t.Logf("XMSS GenPK (h=12): %s", time.Since(start))

	// XMSS at h'=8, w=256 (fallback hypertree layer).
	wpF, _ := wotsc.NewWOTSPlusCParams(16, 16, 256, 0, 2040, 32)
	xpF := XMSSParams{Height: 8, WOTS: wpF}
	start = time.Now()
	_, _ = xpF.GenPK(p, sk, base)
	t.Logf("XMSS GenPK (h=8 w=256): %s", time.Since(start))
}
