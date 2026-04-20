package xmss

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
	"github.com/andrepatta/hashsig/go/wotsc"
)

func hexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

// --- JSON vector schema --------------------------------------------

type xmssFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type uxmssAuthPathCase struct {
	Name      string         `json:"name"`
	Kind      string         `json:"kind"`
	NumLeaves int            `json:"num_leaves"`
	Expected  map[string]int `json:"expected"`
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

type balancedRoundtripCase struct {
	Name            string         `json:"name"`
	Kind            string         `json:"kind"`
	Height          int            `json:"height"`
	WOTS            map[string]int `json:"wots"`
	PKSeedHex       string         `json:"pk_seed_hex"`
	BaseADRS        adrsSpec       `json:"base_adrs"`
	SKSeedHex       string         `json:"sk_seed_hex"`
	MsgHex          string         `json:"msg_hex"`
	Idx             uint32         `json:"idx"`
	ExpectedRootHex string         `json:"expected_root_hex"`
	ExpectedSigHex  string         `json:"expected_sig_hex"`
}

type uxmssRoundtripCase struct {
	Name            string         `json:"name"`
	Kind            string         `json:"kind"`
	NumLeaves       int            `json:"num_leaves"`
	WOTSPlusC       map[string]int `json:"wotsplusc"`
	PKSeedHex       string         `json:"pk_seed_hex"`
	BaseADRS        adrsSpec       `json:"base_adrs"`
	SKSeedHex       string         `json:"sk_seed_hex"`
	MsgHex          string         `json:"msg_hex"`
	Q               int            `json:"q"`
	ExpectedRootHex string         `json:"expected_root_hex"`
	ExpectedSigHex  string         `json:"expected_sig_hex"`
}

// Structural tests for unbalanced XMSS (§B.3). Known-answer validation
// against costs.sage / reference implementations lives in separate KAT fixtures.
//
// The WOTS+C parameters used below are from docs/parameters/ (SHRINCS
// OTS at L1): n=16, w=16, z=14, ℓ=18. S is a representative in-range
// value; any value in [0, len1·(w-1)] suffices for structural
// round-tripping. Keep RBits generous so the counter search always
// terminates in tests.

func uxmssTestParams(n int) UXMSSParams {
	// Use z=0, S=240 (the same fast-grinding parameters as
	// TestWOTSPlusCRoundTrip). A z>0 test would require running
	// security.sage to pick a feasible S; structural round-trip
	// is what we're validating here.
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		panic(err)
	}
	return UXMSSParams{NumLeaves: n, WOTS: wp}
}

func TestUXMSSRoundTrip(t *testing.T) {
	p := testParams()
	xp := uxmssTestParams(5) // small tree — every leaf exercised
	sk := bytes.Repeat([]byte{0x77}, 16)
	var base hash.ADRS
	base.SetLayer(0)
	base.SetTree(0)

	root, err := xp.GenPK(p, sk, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 16 {
		t.Fatalf("root size: got %d want 16", len(root))
	}

	msg := bytes.Repeat([]byte{0xA5}, 16)
	for q := range xp.NumLeaves {
		sig, err := xp.Sign(p, sk, msg, q, base)
		if err != nil {
			t.Fatalf("sign q=%d: %v", q, err)
		}
		if len(sig) != xp.SigSize(q) {
			t.Fatalf("sig size q=%d: got %d want %d", q, len(sig), xp.SigSize(q))
		}
		got, err := xp.PKFromSig(p, msg, q, sig, base)
		if err != nil {
			t.Fatalf("verify q=%d: %v", q, err)
		}
		if !bytes.Equal(got, root) {
			t.Fatalf("verify q=%d: recovered root != GenPK root", q)
		}
	}
}

// TestXmssVectors walks the KAT cases in test-vectors/xmss.json. The
// unbalanced auth-path length KAT pins the §B.3 left-filled geometry.
func TestXmssVectors(t *testing.T) {
	var f xmssFile
	testvectors.Unmarshal(t, "xmss", &f)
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
			case "uxmss_authpath_length":
				var c uxmssAuthPathCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode: %v", err)
				}
				xp := uxmssTestParams(c.NumLeaves)
				for qs, want := range c.Expected {
					q, err := strconv.Atoi(qs)
					if err != nil {
						t.Fatalf("bad leaf key %q: %v", qs, err)
					}
					if got := xp.AuthPathLen(q); got != want {
						t.Fatalf("AuthPathLen(q=%d): got %d want %d", q, got, want)
					}
				}
			case "balanced_roundtrip":
				var c balancedRoundtripCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode balanced_roundtrip: %v", err)
				}
				p := &hash.Params{N: c.WOTS["n"], PKSeed: hexDecode(t, c.PKSeedHex)}
				wp := wotsc.NewWOTSTWParams(c.WOTS["n"], c.WOTS["m"], c.WOTS["w"])
				xp := XMSSParams{Height: c.Height, WOTS: wp}
				base := c.BaseADRS.rebuild(t)
				sk := hexDecode(t, c.SKSeedHex)
				msg := hexDecode(t, c.MsgHex)
				root, err := xp.GenPK(p, sk, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := hexDecode(t, c.ExpectedRootHex); !bytes.Equal(root, want) {
					t.Fatalf("root: got %x want %x", root, want)
				}
				sig, err := xp.Sign(p, sk, msg, c.Idx, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := hexDecode(t, c.ExpectedSigHex); !bytes.Equal(sig, want) {
					t.Fatalf("sig: got %x want %x", sig, want)
				}
			case "uxmss_roundtrip":
				var c uxmssRoundtripCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode uxmss_roundtrip: %v", err)
				}
				p := &hash.Params{N: c.WOTSPlusC["n"], PKSeed: hexDecode(t, c.PKSeedHex)}
				wp, err := wotsc.NewWOTSPlusCParams(
					c.WOTSPlusC["n"], c.WOTSPlusC["m"], c.WOTSPlusC["w"],
					c.WOTSPlusC["z"], c.WOTSPlusC["s"], c.WOTSPlusC["r_bits"],
				)
				if err != nil {
					t.Fatal(err)
				}
				xp := UXMSSParams{NumLeaves: c.NumLeaves, WOTS: wp}
				base := c.BaseADRS.rebuild(t)
				sk := hexDecode(t, c.SKSeedHex)
				msg := hexDecode(t, c.MsgHex)
				root, err := xp.GenPK(p, sk, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := hexDecode(t, c.ExpectedRootHex); !bytes.Equal(root, want) {
					t.Fatalf("root: got %x want %x", root, want)
				}
				sig, err := xp.Sign(p, sk, msg, c.Q, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := hexDecode(t, c.ExpectedSigHex); !bytes.Equal(sig, want) {
					t.Fatalf("sig: got %x want %x", sig, want)
				}
			default:
				t.Fatalf("unknown kind %q", head.Kind)
			}
		})
	}
}

func TestUXMSSWrongIndexFails(t *testing.T) {
	p := testParams()
	xp := uxmssTestParams(5)
	sk := bytes.Repeat([]byte{0x77}, 16)
	var base hash.ADRS
	msg := bytes.Repeat([]byte{0xA5}, 16)

	root, _ := xp.GenPK(p, sk, base)
	// Sign at q=2, attempt to verify at q=1. Signature length mismatch
	// is the primary defense: a q=2 sig has a longer auth path than a
	// q=1 sig expects, so verification must reject on size alone.
	sig, err := xp.Sign(p, sk, msg, 2, base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xp.PKFromSig(p, msg, 1, sig, base); err == nil {
		t.Fatal("expected size-mismatch error when verifying q=2 sig at q=1")
	}

	// Same-length case: q=3 sig (len 4) re-submitted at q=2 (also len 3)? no, different lengths.
	// Use deepest pair (q=N-2 vs q=N-1) which share path length N-1.
	sigDeep, err := xp.Sign(p, sk, msg, xp.NumLeaves-2, base)
	if err != nil {
		t.Fatal(err)
	}
	// Verifying a q=N-2 sig under q=N-1 should either error at the WOTS+C
	// layer (keypair ADRS differs, so counter predicate fails) or recover
	// a root distinct from the tree's actual root. Both are acceptable
	// rejections — a silent accept would be a bug.
	got, err := xp.PKFromSig(p, msg, xp.NumLeaves-1, sigDeep, base)
	if err == nil && bytes.Equal(got, root) {
		t.Fatal("sig at leaf N-2 verified under leaf N-1")
	}
}

func TestUXMSSTamperedAuthPathFails(t *testing.T) {
	p := testParams()
	xp := uxmssTestParams(5)
	sk := bytes.Repeat([]byte{0x77}, 16)
	var base hash.ADRS
	msg := bytes.Repeat([]byte{0xA5}, 16)

	root, _ := xp.GenPK(p, sk, base)
	sig, err := xp.Sign(p, sk, msg, 3, base)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), sig...)
	// Flip a byte inside the auth-path region.
	bad[xp.WOTS.SigSize()+1] ^= 0xff
	got, err := xp.PKFromSig(p, msg, 3, bad, base)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, root) {
		t.Fatal("tampered auth path recovered the original root")
	}
}

func TestUXMSSRejectsWOTSTWParams(t *testing.T) {
	wp := wotsc.NewWOTSTWParams(16, 16, 16)
	xp := UXMSSParams{NumLeaves: 4, WOTS: wp}
	if err := xp.Validate(); err == nil {
		t.Fatal("expected rejection of WOTS-TW params in unbalanced XMSS")
	}
}

func TestUXMSSRejectsTinyTree(t *testing.T) {
	wp, _ := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	xp := UXMSSParams{NumLeaves: 1, WOTS: wp}
	if err := xp.Validate(); err == nil {
		t.Fatal("expected rejection of NumLeaves < 2")
	}
}
