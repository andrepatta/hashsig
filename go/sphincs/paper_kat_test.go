package sphincs

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
	"github.com/andrepatta/hashsig/go/pors"
	"github.com/andrepatta/hashsig/go/wotsc"
)

func sphincsHexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

// sphincsPaperCase mirrors the schema of test-vectors/sphincs.json entries
// with kind "paper_parameter_set". Field names match the paper oracle
// produced by costs.sage (see README under test-vectors/).
type sphincsPaperCase struct {
	Name               string  `json:"name"`
	Kind               string  `json:"kind"`
	Scheme             string  `json:"scheme"`
	QsLog2             int     `json:"q_s_log2"`
	H                  int     `json:"h"`
	D                  int     `json:"d"`
	A                  int     `json:"a"`
	K                  int     `json:"k"`
	W                  int     `json:"w"`
	Swn                int     `json:"swn"`
	L                  int     `json:"l"`
	T                  int     `json:"t"`
	MMax               int     `json:"m_max"`
	SigSizeBytes       int     `json:"sig_size_bytes"`
	SecurityBits       float64 `json:"security_bits"`
	SignCompressions   int     `json:"sign_compressions"`
	VerifyCompressions int     `json:"verify_compressions"`
}

type sphincsFile struct {
	Primitive string            `json:"primitive"`
	NBytes    int               `json:"n_bytes"`
	Cases     []json.RawMessage `json:"cases"`
}

// loadSphincsPaperCases returns only the "paper_parameter_set" entries.
func loadSphincsPaperCases(t *testing.T) (int, []sphincsPaperCase) {
	t.Helper()
	var f sphincsFile
	testvectors.Unmarshal(t, "sphincs", &f)
	var out []sphincsPaperCase
	for _, raw := range f.Cases {
		var head struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			t.Fatalf("decode case head: %v", err)
		}
		if head.Kind != "paper_parameter_set" {
			continue
		}
		var c sphincsPaperCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("decode paper case: %v", err)
		}
		out = append(out, c)
	}
	return f.NBytes, out
}

// TestKATPaperSigSizes asserts that SigSize() matches the paper oracle
// byte-exact. Paper §11 keeps the grinding counter inside PRFmsg — R is
// on the wire at 2N bytes and no counter is stored. R size = 2N = 32 B
// per costs.sage `randomness_size = 32`, matched by SPHINCSParams.RSize().
func TestKATPaperSigSizes(t *testing.T) {
	n, cases := loadSphincsPaperCases(t)
	if n != 16 {
		t.Fatalf("fixture N mismatch: %d", n)
	}
	for _, pset := range cases {
		t.Run(pset.Name, func(t *testing.T) {
			if pset.Scheme != "W+C_P+FP" {
				t.Skipf("unsupported scheme %q", pset.Scheme)
			}
			wp, err := wotsc.NewWOTSPlusCParams(16, 16, pset.W, 0, pset.Swn, 32)
			if err != nil {
				t.Fatal(err)
			}
			if wp.Ell != pset.L {
				t.Fatalf("WOTS ℓ mismatch: got %d want %d", wp.Ell, pset.L)
			}
			porsP := pors.PORSParams{N: 16, K: pset.K, ALog2: pset.A, RBits: 32, MMax: pset.MMax}
			if porsP.TotalLeaves() != pset.T {
				t.Fatalf("PORS t mismatch: got %d want %d", porsP.TotalLeaves(), pset.T)
			}
			sp := SPHINCSParams{
				N: 16, H: pset.H, D: pset.D,
				WOTS: wp, PORS: porsP, RBits: 32,
			}
			if err := sp.Validate(); err != nil {
				t.Fatalf("SPHINCSParams.Validate: %v", err)
			}
			if sp.SigSize() != pset.SigSizeBytes {
				t.Fatalf("SigSize: got %d want paper %d",
					sp.SigSize(), pset.SigSizeBytes)
			}
		})
	}
}

// sphincsRoundtripParams mirrors the "sphincs_roundtrip" case schema in
// test-vectors/sphincs.json. Nested sub-objects carry the WOTS+C and PORS
// parameter sets so a single case fully specifies a SPHINCS+ instance.
type sphincsRoundtripParams struct {
	N         int            `json:"n"`
	H         int            `json:"h"`
	D         int            `json:"d"`
	RBits     int            `json:"r_bits"`
	WOTSPlusC map[string]int `json:"wotsplusc"`
	PORS      map[string]int `json:"pors"`
}

type sphincsRoundtripCase struct {
	Name              string                 `json:"name"`
	Kind              string                 `json:"kind"`
	Params            sphincsRoundtripParams `json:"params"`
	PKSeedHex         string                 `json:"pk_seed_hex"`
	SKSeedHex         string                 `json:"sk_seed_hex"`
	SKPRFHex          string                 `json:"sk_prf_hex"`
	OptHex            string                 `json:"opt_hex"`
	MsgHex            string                 `json:"msg_hex"`
	ExpectedPKRootHex string                 `json:"expected_pk_root_hex"`
	ExpectedSigHex    string                 `json:"expected_sig_hex"`
}

// TestSPHINCSRoundtripVectors pins byte-exact (pk_root, sig) for every
// "sphincs_roundtrip" case. The parameters are small enough to run in
// milliseconds; the KAT catches any drift in outer grinding, R derivation,
// or hypertree layering.
func TestSPHINCSRoundtripVectors(t *testing.T) {
	var f sphincsFile
	testvectors.Unmarshal(t, "sphincs", &f)
	for _, raw := range f.Cases {
		var head struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(raw, &head); err != nil {
			t.Fatalf("decode head: %v", err)
		}
		if head.Kind != "sphincs_roundtrip" {
			continue
		}
		var c sphincsRoundtripCase
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("decode sphincs_roundtrip: %v", err)
		}
		t.Run(c.Name, func(t *testing.T) {
			p := &hash.Params{N: c.Params.N, PKSeed: sphincsHexDecode(t, c.PKSeedHex)}
			wp, err := wotsc.NewWOTSPlusCParams(
				c.Params.WOTSPlusC["n"], c.Params.WOTSPlusC["m"], c.Params.WOTSPlusC["w"],
				c.Params.WOTSPlusC["z"], c.Params.WOTSPlusC["s"], c.Params.WOTSPlusC["r_bits"],
			)
			if err != nil {
				t.Fatal(err)
			}
			porsP := pors.PORSParams{
				N: c.Params.PORS["n"], K: c.Params.PORS["k"], ALog2: c.Params.PORS["a"],
				RBits: c.Params.PORS["r_bits"], MMax: c.Params.PORS["m_max"],
			}
			sp := SPHINCSParams{
				N: c.Params.N, H: c.Params.H, D: c.Params.D,
				WOTS: wp, PORS: porsP, RBits: c.Params.RBits,
			}
			pkRoot, err := sp.GenPK(p, sphincsHexDecode(t, c.SKSeedHex))
			if err != nil {
				t.Fatal(err)
			}
			if want := sphincsHexDecode(t, c.ExpectedPKRootHex); !bytes.Equal(pkRoot, want) {
				t.Fatalf("pk_root: got %x want %x", pkRoot, want)
			}
			sig, err := sp.Sign(p,
				sphincsHexDecode(t, c.SKSeedHex),
				sphincsHexDecode(t, c.SKPRFHex),
				sphincsHexDecode(t, c.OptHex),
				sphincsHexDecode(t, c.MsgHex),
				pkRoot,
			)
			if err != nil {
				t.Fatal(err)
			}
			if want := sphincsHexDecode(t, c.ExpectedSigHex); !bytes.Equal(sig, want) {
				t.Fatalf("sig: got %x want %x", sig, want)
			}
		})
	}
}

// TestKATBalancedTreeHeight cross-checks that our PORSParams.TreeHeight
// matches the ceil(log2(t)) implied by the paper's (k, a).
func TestKATBalancedTreeHeight(t *testing.T) {
	_, cases := loadSphincsPaperCases(t)
	for _, pset := range cases {
		t.Run(pset.Name, func(t *testing.T) {
			porsP := pors.PORSParams{N: 16, K: pset.K, ALog2: pset.A, RBits: 32, MMax: pset.MMax}
			wantH := 0
			for x := pset.T - 1; x > 0; x >>= 1 {
				wantH++
			}
			if porsP.TreeHeight() != wantH {
				t.Fatalf("TreeHeight: got %d want %d", porsP.TreeHeight(), wantH)
			}
		})
	}
}
