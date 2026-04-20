package octopus

import (
	"encoding/json"
	"math/rand/v2"
	"sort"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

// --- JSON vector schema --------------------------------------------

type octopusFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type balancedCase struct {
	Name         string        `json:"name"`
	Kind         string        `json:"kind"`
	H            int           `json:"h"`
	Leaves       []uint32      `json:"leaves"`
	ExpectedAuth []OctopusNode `json:"expected_auth"`
}

type balancedLengthOnlyCase struct {
	Name               string   `json:"name"`
	Kind               string   `json:"kind"`
	H                  int      `json:"h"`
	Leaves             []uint32 `json:"leaves"`
	ExpectedAuthLength int      `json:"expected_auth_length"`
}

type mixedCase struct {
	Name         string        `json:"name"`
	Kind         string        `json:"kind"`
	H            int           `json:"h"`
	Leaves       []OctopusNode `json:"leaves"`
	ExpectedAuth []OctopusNode `json:"expected_auth"`
}

// --- Octopus KATs from test-vectors/octopus.json --------------------

// Paper §C Fig 21 and related KATs pin the canonical auth-node output
// order for the balanced and mixed-depth Octopus algorithms.
func TestOctopusVectors(t *testing.T) {
	var f octopusFile
	testvectors.Unmarshal(t, "octopus", &f)
	for _, raw := range f.Cases {
		var head struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			t.Fatalf("decode head: %v", err)
		}
		t.Run(head.Name, func(t *testing.T) {
			switch head.Kind {
			case "balanced":
				var c balancedCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode balanced: %v", err)
				}
				got := Octopus(c.Leaves, c.H)
				compareAuth(t, got, c.ExpectedAuth)
			case "balanced_length_only":
				var c balancedLengthOnlyCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode balanced_length_only: %v", err)
				}
				got := Octopus(c.Leaves, c.H)
				if len(got) != c.ExpectedAuthLength {
					t.Fatalf("auth length: got %d want %d", len(got), c.ExpectedAuthLength)
				}
			case "mixed":
				var c mixedCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode mixed: %v", err)
				}
				got := OctopusMixed(c.Leaves, c.H)
				compareAuth(t, got, c.ExpectedAuth)
			default:
				t.Fatalf("unknown kind %q", head.Kind)
			}
		})
	}
}

func compareAuth(t *testing.T, got, want []OctopusNode) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("auth size: got %d want %d (%+v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("auth[%d]: got %+v want %+v", i, got[i], want[i])
		}
	}
}

// Sanity: for balanced t=2^20, K=8, Octopus should typically yield ~80 auth
// nodes (roughly K·(h - log2 K) = 8·17 with merges). Fewer than ~120 should
// be the rule; if our generalized Octopus is broken, sizes will balloon.
func TestOctopusSizeDistributionCompactParams(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	h := 20
	trials := 200
	var over105, over118, over200 int
	for range trials {
		seen := map[uint32]struct{}{}
		for len(seen) < 8 {
			seen[uint32(rand.Uint32()&((1<<20)-1))] = struct{}{}
		}
		idx := make([]uint32, 0, 8)
		for k := range seen {
			idx = append(idx, k)
		}
		sort.Slice(idx, func(i, j int) bool { return idx[i] < idx[j] })
		got := len(Octopus(idx, h))
		if got > 105 {
			over105++
		}
		if got > 118 {
			over118++
		}
		if got > 200 {
			over200++
		}
	}
	t.Logf("Octopus sizes over %d trials: >105=%d, >118=%d, >200=%d", trials, over105, over118, over200)
}
