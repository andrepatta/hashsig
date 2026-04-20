package hd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

// --- Structural tests ------------------------------------------------

func TestDeriveMasterRejectsEmptyInput(t *testing.T) {
	if _, _, err := DeriveMaster(nil); err == nil {
		t.Fatal("DeriveMaster accepted empty rootSeed")
	}
	if _, _, err := DeriveMaster([]byte{}); err == nil {
		t.Fatal("DeriveMaster accepted zero-length rootSeed")
	}
}

func TestDeriveMasterSizes(t *testing.T) {
	seed, cc, err := DeriveMaster([]byte("test root"))
	if err != nil {
		t.Fatal(err)
	}
	if len(seed) != SeedLen {
		t.Fatalf("seed len: got %d want %d", len(seed), SeedLen)
	}
	if len(cc) != ChainCodeLen {
		t.Fatalf("chain code len: got %d want %d", len(cc), ChainCodeLen)
	}
}

func TestDeriveChildRejectsWrongSizes(t *testing.T) {
	badSeed := bytes.Repeat([]byte{0x1}, 16)
	goodCC := bytes.Repeat([]byte{0x2}, ChainCodeLen)
	if _, _, err := DeriveChild(badSeed, goodCC, 0); err == nil {
		t.Fatal("DeriveChild accepted undersized parentSeed")
	}
	goodSeed := bytes.Repeat([]byte{0x1}, SeedLen)
	badCC := bytes.Repeat([]byte{0x2}, 16)
	if _, _, err := DeriveChild(goodSeed, badCC, 0); err == nil {
		t.Fatal("DeriveChild accepted undersized parentChainCode")
	}
}

func TestDeriveChildDeterministic(t *testing.T) {
	seed := bytes.Repeat([]byte{0x33}, SeedLen)
	cc := bytes.Repeat([]byte{0x77}, ChainCodeLen)
	a1, c1, err := DeriveChild(seed, cc, 7)
	if err != nil {
		t.Fatal(err)
	}
	a2, c2, err := DeriveChild(seed, cc, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a1, a2) || !bytes.Equal(c1, c2) {
		t.Fatal("DeriveChild not deterministic")
	}
}

func TestDeriveChildIndexSeparates(t *testing.T) {
	seed := bytes.Repeat([]byte{0x33}, SeedLen)
	cc := bytes.Repeat([]byte{0x77}, ChainCodeLen)
	a, _, _ := DeriveChild(seed, cc, 0)
	b, _, _ := DeriveChild(seed, cc, 1)
	if bytes.Equal(a, b) {
		t.Fatal("adjacent indices yielded identical child seeds")
	}
}

func TestDerivePathEquivalentToIteratedChild(t *testing.T) {
	seed, cc, err := DeriveMaster([]byte("root for path"))
	if err != nil {
		t.Fatal(err)
	}
	path := []uint32{0, 1, 2, 3}

	pathSeed, pathCC, err := DerivePath(seed, cc, path)
	if err != nil {
		t.Fatal(err)
	}

	curSeed, curCC := seed, cc
	for _, idx := range path {
		curSeed, curCC, err = DeriveChild(curSeed, curCC, idx)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(pathSeed, curSeed) || !bytes.Equal(pathCC, curCC) {
		t.Fatal("DerivePath diverges from iterated DeriveChild")
	}
}

// --- KAT dispatch ----------------------------------------------------

type hdFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type deriveMasterCase struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	RootSeedHex      string `json:"root_seed_hex"`
	ExpectedSeedHex  string `json:"expected_seed_hex"`
	ExpectedChainHex string `json:"expected_chain_hex"`
}

type deriveChildCase struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	ParentSeedHex    string `json:"parent_seed_hex"`
	ParentChainHex   string `json:"parent_chain_hex"`
	Index            uint64 `json:"index"` // JSON numbers may exceed uint32 semantics; caller casts.
	ExpectedSeedHex  string `json:"expected_seed_hex"`
	ExpectedChainHex string `json:"expected_chain_hex"`
}

type derivePathCase struct {
	Name             string   `json:"name"`
	Kind             string   `json:"kind"`
	ParentSeedHex    string   `json:"parent_seed_hex"`
	ParentChainHex   string   `json:"parent_chain_hex"`
	Path             []uint32 `json:"path"`
	ExpectedSeedHex  string   `json:"expected_seed_hex"`
	ExpectedChainHex string   `json:"expected_chain_hex"`
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func TestHdVectors(t *testing.T) {
	var f hdFile
	testvectors.Unmarshal(t, "hd", &f)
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
			case "derive_master":
				var c deriveMasterCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode derive_master: %v", err)
				}
				seed, cc, err := DeriveMaster(decodeHex(t, c.RootSeedHex))
				if err != nil {
					t.Fatal(err)
				}
				if want := decodeHex(t, c.ExpectedSeedHex); !bytes.Equal(seed, want) {
					t.Fatalf("seed: got %x want %x", seed, want)
				}
				if want := decodeHex(t, c.ExpectedChainHex); !bytes.Equal(cc, want) {
					t.Fatalf("chainCode: got %x want %x", cc, want)
				}
			case "derive_child":
				var c deriveChildCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode derive_child: %v", err)
				}
				if c.Index > uint64(^uint32(0)) {
					t.Fatalf("index %d exceeds uint32", c.Index)
				}
				seed, cc, err := DeriveChild(
					decodeHex(t, c.ParentSeedHex),
					decodeHex(t, c.ParentChainHex),
					uint32(c.Index),
				)
				if err != nil {
					t.Fatal(err)
				}
				if want := decodeHex(t, c.ExpectedSeedHex); !bytes.Equal(seed, want) {
					t.Fatalf("seed: got %x want %x", seed, want)
				}
				if want := decodeHex(t, c.ExpectedChainHex); !bytes.Equal(cc, want) {
					t.Fatalf("chainCode: got %x want %x", cc, want)
				}
			case "derive_path":
				var c derivePathCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode derive_path: %v", err)
				}
				seed, cc, err := DerivePath(
					decodeHex(t, c.ParentSeedHex),
					decodeHex(t, c.ParentChainHex),
					c.Path,
				)
				if err != nil {
					t.Fatal(err)
				}
				if want := decodeHex(t, c.ExpectedSeedHex); !bytes.Equal(seed, want) {
					t.Fatalf("seed: got %x want %x", seed, want)
				}
				if want := decodeHex(t, c.ExpectedChainHex); !bytes.Equal(cc, want) {
					t.Fatalf("chainCode: got %x want %x", cc, want)
				}
			default:
				t.Fatalf("unknown kind %q", head.Kind)
			}
		})
	}
}
