package pors

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

// --- JSON vector schema --------------------------------------------

type porsFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type hashToSubsetCase struct {
	Name            string    `json:"name"`
	Kind            string    `json:"kind"`
	DigestHex       string    `json:"digest_hex"`
	TauOffsetBits   int       `json:"tau_offset_bits"`
	K               int       `json:"k"`
	A               int       `json:"a"`
	T               int       `json:"t"`
	ExpectedOK      bool      `json:"expected_ok"`
	ExpectedTau     string    `json:"expected_tau"`
	ExpectedIndices []uint32  `json:"expected_indices"`
}

type treeShapeLeafRange struct {
	Range     [2]int `json:"range"`
	Level     int    `json:"level"`
	PosOffset int    `json:"pos_offset"`
}

type treeShapeCase struct {
	Name                string              `json:"name"`
	Kind                string              `json:"kind"`
	N                   int                 `json:"n"`
	K                   int                 `json:"k"`
	A                   int                 `json:"a"`
	RBits               int                 `json:"r_bits"`
	MMax                int                 `json:"m_max"`
	ExpectedTotalLeaves int                 `json:"expected_total_leaves"`
	ExpectedTreeHeight  int                 `json:"expected_tree_height"`
	ExpectedBalanced    bool                `json:"expected_balanced"`
	LeafCoordsAll       bool                `json:"leaf_coords_all"`
	BottomLeaves        *treeShapeLeafRange `json:"bottom_leaves,omitempty"`
	UpperLeaves         *treeShapeLeafRange `json:"upper_leaves,omitempty"`
}

type adrsSpec struct {
	BytesHex string `json:"bytes_hex"`
}

func (a adrsSpec) rebuild(t *testing.T) hash.ADRS {
	t.Helper()
	raw, err := hex.DecodeString(a.BytesHex)
	if err != nil || len(raw) != 22 {
		t.Fatalf("adrs bytes: err=%v len=%d", err, len(raw))
	}
	var arr [22]byte
	copy(arr[:], raw)
	return hash.ADRSFromBytes(arr)
}

type porsRoundtripCase struct {
	Name            string         `json:"name"`
	Kind            string         `json:"kind"`
	Params          map[string]int `json:"params"`
	PKSeedHex       string         `json:"pk_seed_hex"`
	BaseADRS        adrsSpec       `json:"base_adrs"`
	SKSeedHex       string         `json:"sk_seed_hex"`
	MsgHex          string         `json:"msg_hex"`
	ExpectedRootHex string         `json:"expected_root_hex"`
	ExpectedSigHex  string         `json:"expected_sig_hex"`
}

func porsHexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func loadPorsVectors(t *testing.T) porsFile {
	t.Helper()
	var f porsFile
	testvectors.Unmarshal(t, "pors", &f)
	return f
}

func testParams() *hash.Params {
	return &hash.Params{
		N:      16,
		PKSeed: bytes.Repeat([]byte{0xAA}, 16),
	}
}

// --- HashToSubset / tree-shape KAT dispatch -------------------------

func TestPorsVectors(t *testing.T) {
	f := loadPorsVectors(t)
	for _, raw := range f.Cases {
		var head struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			t.Fatalf("decode case head: %v", err)
		}
		t.Run(head.Name, func(t *testing.T) {
			switch head.Kind {
			case "hashtosubset":
				var c hashToSubsetCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode hashtosubset: %v", err)
				}
				digest, err := hex.DecodeString(c.DigestHex)
				if err != nil {
					t.Fatalf("digest hex: %v", err)
				}
				tau, idx, ok := HashToSubset(digest, c.TauOffsetBits, c.K, c.A, c.T)
				if ok != c.ExpectedOK {
					t.Fatalf("ok: got %v want %v", ok, c.ExpectedOK)
				}
				if !ok {
					return
				}
				if c.ExpectedTau != "" {
					wantTau, err := strconv.ParseUint(c.ExpectedTau, 16, 64)
					if err != nil {
						t.Fatalf("tau parse: %v", err)
					}
					if tau != wantTau {
						t.Fatalf("tau: got 0x%X want 0x%X", tau, wantTau)
					}
				}
				if c.ExpectedIndices != nil && !equalU32(idx, c.ExpectedIndices) {
					t.Fatalf("indices: got %v want %v", idx, c.ExpectedIndices)
				}
			case "pors_roundtrip":
				var c porsRoundtripCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode pors_roundtrip: %v", err)
				}
				pp := PORSParams{
					N: c.Params["n"], K: c.Params["k"], ALog2: c.Params["a"],
					RBits: c.Params["r_bits"], MMax: c.Params["m_max"],
				}
				p := &hash.Params{N: c.Params["n"], PKSeed: porsHexDecode(t, c.PKSeedHex)}
				base := c.BaseADRS.rebuild(t)
				sk := porsHexDecode(t, c.SKSeedHex)
				msg := porsHexDecode(t, c.MsgHex)
				root, err := pp.GenPK(p, sk, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := porsHexDecode(t, c.ExpectedRootHex); !bytes.Equal(root, want) {
					t.Fatalf("root: got %x want %x", root, want)
				}
				sig, err := pp.Sign(p, sk, msg, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := porsHexDecode(t, c.ExpectedSigHex); !bytes.Equal(sig, want) {
					t.Fatalf("sig: got %x want %x", sig, want)
				}
			case "treeshape":
				var c treeShapeCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode treeshape: %v", err)
				}
				pp := PORSParams{N: c.N, K: c.K, ALog2: c.A, RBits: c.RBits, MMax: c.MMax}
				if pp.TotalLeaves() != c.ExpectedTotalLeaves {
					t.Fatalf("TotalLeaves: got %d want %d", pp.TotalLeaves(), c.ExpectedTotalLeaves)
				}
				if pp.TreeHeight() != c.ExpectedTreeHeight {
					t.Fatalf("TreeHeight: got %d want %d", pp.TreeHeight(), c.ExpectedTreeHeight)
				}
				if pp.IsBalanced() != c.ExpectedBalanced {
					t.Fatalf("IsBalanced: got %v want %v", pp.IsBalanced(), c.ExpectedBalanced)
				}
				if c.LeafCoordsAll {
					for i := 0; i < pp.TotalLeaves(); i++ {
						lvl, pos := pp.leafCoords(uint32(i))
						if int(lvl) != pp.TreeHeight() || int(pos) != i {
							t.Fatalf("leaf %d: got (%d,%d) want (%d,%d)", i, lvl, pos, pp.TreeHeight(), i)
						}
					}
				}
				if c.BottomLeaves != nil {
					for i := c.BottomLeaves.Range[0]; i < c.BottomLeaves.Range[1]; i++ {
						lvl, pos := pp.leafCoords(uint32(i))
						wantPos := i + c.BottomLeaves.PosOffset
						if int(lvl) != c.BottomLeaves.Level || int(pos) != wantPos {
							t.Fatalf("bottom leaf %d: got (%d,%d) want (%d,%d)",
								i, lvl, pos, c.BottomLeaves.Level, wantPos)
						}
					}
				}
				if c.UpperLeaves != nil {
					for i := c.UpperLeaves.Range[0]; i < c.UpperLeaves.Range[1]; i++ {
						lvl, pos := pp.leafCoords(uint32(i))
						wantPos := i + c.UpperLeaves.PosOffset
						if int(lvl) != c.UpperLeaves.Level || int(pos) != wantPos {
							t.Fatalf("upper leaf %d: got (%d,%d) want (%d,%d)",
								i, lvl, pos, c.UpperLeaves.Level, wantPos)
						}
					}
				}
			default:
				t.Fatalf("unknown kind %q", head.Kind)
			}
		})
	}
}

func equalU32(a, b []uint32) bool {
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

// --- PORS+FP round-trip and tamper detection ------------------------

func porsTestParams() PORSParams {
	// Balanced small params: K=2 power of 2 → t = 2·2^3 = 16 leaves,
	// h=4, standard balanced Merkle. Generous MMax so counter grinding
	// succeeds quickly.
	return PORSParams{N: 16, K: 2, ALog2: 3, RBits: 16, MMax: 8}
}

// porsUnbalancedTestParams exercises the non-power-of-2 tree path:
// K=3, ALog2=2 → t = 12 leaves (not a power of 2). The left-filled
// layout has x = 2L = 2·(12-8) = 8 bottom leaves at level 4 and 4 upper
// direct leaves at level 3. Every Octopus walk mixes depths.
func porsUnbalancedTestParams() PORSParams {
	return PORSParams{N: 16, K: 3, ALog2: 2, RBits: 20, MMax: 10}
}

func porsTestBase() hash.ADRS {
	var a hash.ADRS
	a.SetLayer(0)
	a.SetTree(0xABCD)
	a.SetKeyPair(7)
	return a
}

func TestPORSRoundTrip(t *testing.T) {
	p := testParams()
	pp := porsTestParams()
	sk := bytes.Repeat([]byte{0x42}, 16)
	base := porsTestBase()

	root, err := pp.GenPK(p, sk, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != pp.N {
		t.Fatalf("root size: got %d want %d", len(root), pp.N)
	}

	msg := bytes.Repeat([]byte{0x5C}, 32)
	sig, err := pp.Sign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != pp.SigSize() {
		t.Fatalf("sig size: got %d want %d", len(sig), pp.SigSize())
	}

	got, err := pp.PKFromSig(p, msg, sig, base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, root) {
		t.Fatal("recovered root != GenPK root")
	}
}

func TestPORSTamperedCounterFails(t *testing.T) {
	p := testParams()
	pp := porsTestParams()
	sk := bytes.Repeat([]byte{0x42}, 16)
	base := porsTestBase()
	msg := bytes.Repeat([]byte{0x5C}, 32)

	root, _ := pp.GenPK(p, sk, base)
	sig, err := pp.Sign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 0xff // flip counter bit
	got, err := pp.PKFromSig(p, msg, bad, base)
	if err != nil {
		return // acceptable: counter-rotated digest fails hash-to-subset
	}
	if bytes.Equal(got, root) {
		t.Fatal("tampered counter yielded original root")
	}
}

func TestPORSTamperedSkFails(t *testing.T) {
	p := testParams()
	pp := porsTestParams()
	sk := bytes.Repeat([]byte{0x42}, 16)
	base := porsTestBase()
	msg := bytes.Repeat([]byte{0x5C}, 32)

	root, _ := pp.GenPK(p, sk, base)
	sig, err := pp.Sign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	// Flip inside the first revealed sk (after the counter bytes).
	bad := append([]byte(nil), sig...)
	bad[pp.CounterBytes()+2] ^= 0xff
	got, err := pp.PKFromSig(p, msg, bad, base)
	if err != nil {
		return
	}
	if bytes.Equal(got, root) {
		t.Fatal("tampered sk yielded original root")
	}
}

func TestPORSTamperedAuthFails(t *testing.T) {
	p := testParams()
	pp := porsTestParams()
	sk := bytes.Repeat([]byte{0x42}, 16)
	base := porsTestBase()
	msg := bytes.Repeat([]byte{0x5C}, 32)

	root, _ := pp.GenPK(p, sk, base)
	sig, err := pp.Sign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte in the auth-set region (after counter + k·N sks).
	authOff := pp.CounterBytes() + pp.K*pp.N
	bad := append([]byte(nil), sig...)
	bad[authOff+1] ^= 0xff
	got, err := pp.PKFromSig(p, msg, bad, base)
	if err != nil {
		return
	}
	if bytes.Equal(got, root) {
		t.Fatal("tampered auth value yielded original root")
	}
}

// --- Parameter validation -------------------------------------------

func TestPORSValidateRejectsBadParams(t *testing.T) {
	cases := map[string]PORSParams{
		"k-zero":       {N: 16, K: 0, ALog2: 3, RBits: 16, MMax: 5},
		"m-below-k":    {N: 16, K: 3, ALog2: 3, RBits: 16, MMax: 2},
		"alog2-zero":   {N: 16, K: 3, ALog2: 0, RBits: 16, MMax: 5},
		"rbits-zero":   {N: 16, K: 3, ALog2: 3, RBits: 0, MMax: 5},
		"bit-overflow": {N: 16, K: 100, ALog2: 20, RBits: 16, MMax: 100},
	}
	for name, pp := range cases {
		if err := pp.Validate(); err == nil {
			t.Fatalf("case %q: expected validation error", name)
		}
	}
}

// Round-trip on the unbalanced path.
func TestPORSUnbalancedRoundTrip(t *testing.T) {
	p := testParams()
	pp := porsUnbalancedTestParams()
	sk := bytes.Repeat([]byte{0x42}, 16)
	base := porsTestBase()

	root, err := pp.GenPK(p, sk, base)
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte{0x5C}, 32)
	sig, err := pp.Sign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pp.PKFromSig(p, msg, sig, base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, root) {
		t.Fatal("unbalanced: recovered root != GenPK root")
	}
}
