package hash

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

// --- JSON vector schema --------------------------------------------

type hashFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type adrsCompressCase struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	Layer            uint32 `json:"layer"`
	Tree             string `json:"tree"`
	Type             uint32 `json:"type"`
	KeyPair          uint32 `json:"keypair"`
	Chain            uint32 `json:"chain"`
	Hash             uint32 `json:"hash"`
	ExpectedBytesHex string `json:"expected_bytes_hex"`
}

type adrsSpec struct {
	BytesHex string `json:"bytes_hex"`
}

func (a adrsSpec) rebuild(t *testing.T) ADRS {
	t.Helper()
	raw, err := hex.DecodeString(a.BytesHex)
	if err != nil || len(raw) != 22 {
		t.Fatalf("adrs bytes: err=%v len=%d", err, len(raw))
	}
	var arr [22]byte
	copy(arr[:], raw)
	return ADRSFromBytes(arr)
}

type fCase struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	PKSeedHex      string   `json:"pk_seed_hex"`
	ADRS           adrsSpec `json:"adrs"`
	InputHex       string   `json:"input_hex"`
	ExpectedDigest string   `json:"expected_digest_hex"`
}

type hCase struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	PKSeedHex      string   `json:"pk_seed_hex"`
	ADRS           adrsSpec `json:"adrs"`
	LeftHex        string   `json:"left_hex"`
	RightHex       string   `json:"right_hex"`
	ExpectedDigest string   `json:"expected_digest_hex"`
}

type tlCase struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	PKSeedHex      string   `json:"pk_seed_hex"`
	ADRS           adrsSpec `json:"adrs"`
	InputsHex      []string `json:"inputs_hex"`
	ExpectedDigest string   `json:"expected_digest_hex"`
}

type prfCase struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	PKSeedHex      string   `json:"pk_seed_hex"`
	ADRS           adrsSpec `json:"adrs"`
	SKSeedHex      string   `json:"sk_seed_hex"`
	ExpectedDigest string   `json:"expected_digest_hex"`
}

type prfmsgrCase struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	SKPRFHex       string `json:"sk_prf_hex"`
	OptHex         string `json:"opt_hex"`
	MsgHex         string `json:"msg_hex"`
	Counter        uint64 `json:"counter"`
	ExpectedDigest string `json:"expected_digest_hex"`
}

type hmsgCase struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	RHex           string `json:"r_hex"`
	PKSeedHex      string `json:"pk_seed_hex"`
	PKRootHex      string `json:"pk_root_hex"`
	MsgHex         string `json:"msg_hex"`
	ExpectedDigest string `json:"expected_digest_hex"`
}

func hashHexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

// Smoke tests: the tweakable hash family must be deterministic, produce
// n-byte outputs, and domain-separate via ADRS. These cover structural
// invariants; known-answer tests against costs.sage live in separate fixtures.

func testParams() *Params {
	return &Params{
		N:      16,
		PKSeed: bytes.Repeat([]byte{0xAA}, 16),
	}
}

func TestFDeterministic(t *testing.T) {
	p := testParams()
	var a ADRS
	a.SetType(AddrTypeWOTSHash)
	a.SetKeyPair(7)
	a.SetChain(3)
	a.SetHash(5)
	m := bytes.Repeat([]byte{0x42}, 16)

	y1 := p.F(a, m)
	y2 := p.F(a, m)
	if !bytes.Equal(y1, y2) {
		t.Fatal("F not deterministic")
	}
	if len(y1) != 16 {
		t.Fatalf("F output size: got %d want 16", len(y1))
	}
}

func TestFDomainSeparation(t *testing.T) {
	p := testParams()
	var a1, a2 ADRS
	a1.SetType(AddrTypeWOTSHash)
	a1.SetChain(1)
	a2.SetType(AddrTypeWOTSHash)
	a2.SetChain(2) // only chain index differs
	m := bytes.Repeat([]byte{0x42}, 16)

	if bytes.Equal(p.F(a1, m), p.F(a2, m)) {
		t.Fatal("F failed to domain-separate on chain index")
	}
}

func TestHTwoInput(t *testing.T) {
	p := testParams()
	var a ADRS
	a.SetType(AddrTypeTree)
	l := bytes.Repeat([]byte{0x11}, 16)
	r := bytes.Repeat([]byte{0x22}, 16)

	// H(M1||M2) must differ from H(M2||M1) — argument order matters.
	if bytes.Equal(p.H(a, l, r), p.H(a, r, l)) {
		t.Fatal("H not order-sensitive")
	}
	// H should equal T_l with two inputs.
	if !bytes.Equal(p.H(a, l, r), p.Tl(a, l, r)) {
		t.Fatal("H diverges from T_l on two inputs")
	}
}

func TestTlVariableArity(t *testing.T) {
	p := testParams()
	var a ADRS
	a.SetType(AddrTypeWOTSPK)
	inputs := make([][]byte, 32)
	for i := range inputs {
		inputs[i] = bytes.Repeat([]byte{byte(i)}, 16)
	}
	y := p.Tl(a, inputs...)
	if len(y) != 16 {
		t.Fatalf("T_l output size: got %d want 16", len(y))
	}
}

func TestPRFSeparatesOnADRS(t *testing.T) {
	p := testParams()
	sk := bytes.Repeat([]byte{0x55}, 16)
	var a1, a2 ADRS
	a1.SetType(AddrTypeWOTSPRF)
	a1.SetKeyPair(10)
	a2.SetType(AddrTypeWOTSPRF)
	a2.SetKeyPair(11)

	if bytes.Equal(p.PRF(sk, a1), p.PRF(sk, a2)) {
		t.Fatal("PRF failed to domain-separate on ADRS")
	}
}

func TestHmsg512Bit(t *testing.T) {
	r := bytes.Repeat([]byte{1}, 16)
	seed := bytes.Repeat([]byte{2}, 16)
	root := bytes.Repeat([]byte{3}, 16)
	msg := []byte("transfer 10 PQBC to alice")
	d := Hmsg(r, seed, root, msg)
	if len(d) != 64 {
		t.Fatalf("Hmsg digest size: got %d want 64", len(d))
	}
	// Different R must produce different digest.
	r2 := bytes.Repeat([]byte{9}, 16)
	if bytes.Equal(d, Hmsg(r2, seed, root, msg)) {
		t.Fatal("Hmsg did not respond to R change")
	}
}

// TestHashVectors drives ADRS and tweakable-hash KATs out of
// test-vectors/hash.json.
func TestHashVectors(t *testing.T) {
	var f hashFile
	testvectors.Unmarshal(t, "hash", &f)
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
			case "adrs_compress":
				var c adrsCompressCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode: %v", err)
				}
				tree, err := strconv.ParseUint(c.Tree, 16, 64)
				if err != nil {
					t.Fatalf("tree hex: %v", err)
				}
				var a ADRS
				a.SetLayer(c.Layer)
				a.SetTree(tree)
				a.SetType(c.Type)
				a.SetKeyPair(c.KeyPair)
				a.SetChain(c.Chain)
				a.SetHash(c.Hash)
				got := a.Bytes()
				want, err := hex.DecodeString(c.ExpectedBytesHex)
				if err != nil {
					t.Fatalf("expected hex: %v", err)
				}
				if !bytes.Equal(got[:], want) {
					t.Fatalf("ADRS bytes: got %x want %x", got, want)
				}
			case "f":
				var c fCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode f: %v", err)
				}
				p := &Params{N: len(hashHexDecode(t, c.ExpectedDigest)), PKSeed: hashHexDecode(t, c.PKSeedHex)}
				got := p.F(c.ADRS.rebuild(t), hashHexDecode(t, c.InputHex))
				if want := hashHexDecode(t, c.ExpectedDigest); !bytes.Equal(got, want) {
					t.Fatalf("F: got %x want %x", got, want)
				}
			case "h":
				var c hCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode h: %v", err)
				}
				p := &Params{N: len(hashHexDecode(t, c.ExpectedDigest)), PKSeed: hashHexDecode(t, c.PKSeedHex)}
				got := p.H(c.ADRS.rebuild(t), hashHexDecode(t, c.LeftHex), hashHexDecode(t, c.RightHex))
				if want := hashHexDecode(t, c.ExpectedDigest); !bytes.Equal(got, want) {
					t.Fatalf("H: got %x want %x", got, want)
				}
			case "tl":
				var c tlCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode tl: %v", err)
				}
				p := &Params{N: len(hashHexDecode(t, c.ExpectedDigest)), PKSeed: hashHexDecode(t, c.PKSeedHex)}
				inputs := make([][]byte, len(c.InputsHex))
				for i, s := range c.InputsHex {
					inputs[i] = hashHexDecode(t, s)
				}
				got := p.Tl(c.ADRS.rebuild(t), inputs...)
				if want := hashHexDecode(t, c.ExpectedDigest); !bytes.Equal(got, want) {
					t.Fatalf("T_l: got %x want %x", got, want)
				}
			case "prf":
				var c prfCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode prf: %v", err)
				}
				p := &Params{N: len(hashHexDecode(t, c.ExpectedDigest)), PKSeed: hashHexDecode(t, c.PKSeedHex)}
				got := p.PRF(hashHexDecode(t, c.SKSeedHex), c.ADRS.rebuild(t))
				if want := hashHexDecode(t, c.ExpectedDigest); !bytes.Equal(got, want) {
					t.Fatalf("PRF: got %x want %x", got, want)
				}
			case "prfmsgr":
				var c prfmsgrCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode prfmsgr: %v", err)
				}
				want := hashHexDecode(t, c.ExpectedDigest)
				p := &Params{N: len(want) / 2}
				got := p.PRFmsgR(hashHexDecode(t, c.SKPRFHex), hashHexDecode(t, c.OptHex), hashHexDecode(t, c.MsgHex), c.Counter)
				if !bytes.Equal(got, want) {
					t.Fatalf("PRFmsgR: got %x want %x", got, want)
				}
			case "hmsg":
				var c hmsgCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode hmsg: %v", err)
				}
				got := Hmsg(
					hashHexDecode(t, c.RHex),
					hashHexDecode(t, c.PKSeedHex),
					hashHexDecode(t, c.PKRootHex),
					hashHexDecode(t, c.MsgHex),
				)
				if want := hashHexDecode(t, c.ExpectedDigest); !bytes.Equal(got, want) {
					t.Fatalf("Hmsg: got %x want %x", got, want)
				}
			default:
				t.Fatalf("unknown kind %q", head.Kind)
			}
		})
	}
}

func TestADRSCloneIndependence(t *testing.T) {
	var a ADRS
	a.SetChain(5)
	b := a.Clone()
	b.SetChain(9)
	if a.Bytes() == b.Bytes() {
		t.Fatal("Clone did not produce an independent copy")
	}
}
