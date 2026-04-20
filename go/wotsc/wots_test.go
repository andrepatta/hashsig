package wotsc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strconv"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

// --- JSON vector schema --------------------------------------------

type wotscFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type basewCase struct {
	Name           string  `json:"name"`
	Kind           string  `json:"kind"`
	W              int     `json:"w"`
	Out            int     `json:"out"`
	InputHex       string  `json:"input_hex"`
	ExpectedDigits []uint8 `json:"expected_digits"`
}

type wotsplusCSizesCase struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	N               int    `json:"n"`
	M               int    `json:"m"`
	W               int    `json:"w"`
	Z               int    `json:"z"`
	S               int    `json:"s"`
	RBits           int    `json:"r_bits"`
	ExpectedEll     int    `json:"expected_ell"`
	ExpectedSigSize int    `json:"expected_sig_size"`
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

type wotstwRoundtripCase struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	N              int      `json:"n"`
	M              int      `json:"m"`
	W              int      `json:"w"`
	PKSeedHex      string   `json:"pk_seed_hex"`
	ADRS           adrsSpec `json:"adrs"`
	SKSeedHex      string   `json:"sk_seed_hex"`
	MsgHex         string   `json:"msg_hex"`
	ExpectedPKHex  string   `json:"expected_pk_hex"`
	ExpectedSigHex string   `json:"expected_sig_hex"`
}

type wotsplusCRoundtripCase struct {
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	N              int      `json:"n"`
	M              int      `json:"m"`
	W              int      `json:"w"`
	Z              int      `json:"z"`
	S              int      `json:"s"`
	RBits          int      `json:"r_bits"`
	PKSeedHex      string   `json:"pk_seed_hex"`
	ADRS           adrsSpec `json:"adrs"`
	SKSeedHex      string   `json:"sk_seed_hex"`
	MsgHex         string   `json:"msg_hex"`
	ExpectedPKHex  string   `json:"expected_pk_hex"`
	ExpectedSigHex string   `json:"expected_sig_hex"`
}

type counterBEPackCase struct {
	Name             string `json:"name"`
	Kind             string `json:"kind"`
	RBits            int    `json:"r_bits"`
	Counter          uint64 `json:"counter"`
	ExpectedBytesHex string `json:"expected_bytes_hex"`
}

func loadWotscVectors(t *testing.T) wotscFile {
	t.Helper()
	var f wotscFile
	testvectors.Unmarshal(t, "wotsc", &f)
	return f
}

func hexDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

// Structural tests for WOTS-TW and WOTS+C. Cover the invariants a
// correct implementation must satisfy: sign/verify round-trip,
// tamper-detection, and signature size matching the paper's arithmetic.

func testParams() *hash.Params {
	return &hash.Params{
		N:      16,
		PKSeed: bytes.Repeat([]byte{0xAA}, 16),
	}
}

func wotsBase() hash.ADRS {
	var a hash.ADRS
	a.SetLayer(0)
	a.SetTree(0x1234567890abcdef)
	a.SetKeyPair(42)
	return a
}

func TestWOTSTWRoundTrip(t *testing.T) {
	p := testParams()
	wp := NewWOTSTWParams(16, 16, 16)
	if wp.Ell != wp.Len1+wp.Len2 {
		t.Fatalf("ell mismatch: got %d want %d", wp.Ell, wp.Len1+wp.Len2)
	}
	sk := bytes.Repeat([]byte{0xCC}, 16)
	msg := bytes.Repeat([]byte{0x5A}, 16)
	base := wotsBase()

	pk := wp.WOTSGenPK(p, sk, base)
	if len(pk) != wp.N {
		t.Fatalf("pk size: got %d want %d", len(pk), wp.N)
	}
	sig, err := wp.WOTSSign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != wp.Ell*wp.N {
		t.Fatalf("sig size: got %d want %d", len(sig), wp.Ell*wp.N)
	}
	pk2, err := wp.WOTSPKFromSig(p, msg, sig, base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk, pk2) {
		t.Fatal("WOTS-TW: recovered pk != generated pk")
	}
}

func TestWOTSTWTamperDetected(t *testing.T) {
	p := testParams()
	wp := NewWOTSTWParams(16, 16, 16)
	sk := bytes.Repeat([]byte{0xCC}, 16)
	msg := bytes.Repeat([]byte{0x5A}, 16)
	base := wotsBase()
	pk := wp.WOTSGenPK(p, sk, base)
	sig, err := wp.WOTSSign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	// Flipping a bit in the message produces a different pk (verify fails).
	msg2 := append([]byte(nil), msg...)
	msg2[0] ^= 0x01
	pk2, err := wp.WOTSPKFromSig(p, msg2, sig, base)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pk, pk2) {
		t.Fatal("WOTS-TW: tampered message yielded identical pk")
	}
}

// TestWOTSPlusCParamsRejectOversizedDigest pins paper §5's single-call
// trial-hash constraint: if len1·log2(w) > 8·N the digest would need
// more bytes than a single tweakable-hash output provides. Reject at
// construction time to keep the code path paper-equivalent.
// TestWOTSPlusCSerialMatchesParallelGrind pins the determinism contract
// for wotsCDigits: the parallel path returns the same (digits, counter)
// pair as the serial path, for every shipped rBits regime. Runs
// wotsCDigitsSerial directly alongside wotsCDigitsParallel at
// `numWorkers = runtime.NumCPU()`, asserts byte-identical output.
// Without this, a race in the atomic update or a mis-striped scan could
// silently ship a valid-but-different counter and invalidate every
// committed roundtrip vector.
func TestWOTSPlusCSerialMatchesParallelGrind(t *testing.T) {
	p := testParams()
	base := wotsBase()
	msg := bytes.Repeat([]byte{0x71}, 16)
	widths := []int{16, 20, 24, 32}
	for _, rBits := range widths {
		t.Run("rBits="+strconv.Itoa(rBits), func(t *testing.T) {
			wp, err := NewWOTSPlusCParams(16, 16, 16, 0, 240, rBits)
			if err != nil {
				t.Fatal(err)
			}
			serialDigits, serialCounter, err := wp.wotsCDigitsSerial(p, base, msg)
			if err != nil {
				t.Fatalf("serial: %v", err)
			}
			// Force the parallel path even on a 1-CPU runner so the
			// equivalence guarantee is exercised regardless of host.
			numWorkers := max(runtime.NumCPU(), 2)
			parDigits, parCounter, err := wp.wotsCDigitsParallel(p, base, msg, numWorkers)
			if err != nil {
				t.Fatalf("parallel: %v", err)
			}
			if serialCounter != parCounter {
				t.Fatalf("counter mismatch: serial=%d parallel=%d", serialCounter, parCounter)
			}
			if !bytes.Equal(serialDigits, parDigits) {
				t.Fatalf("digits mismatch at counter %d: serial=%v parallel=%v",
					serialCounter, serialDigits, parDigits)
			}
		})
	}
}

func TestWOTSPlusCParamsRejectOversizedDigest(t *testing.T) {
	// n=16 (N·8=128 digest bits available) with m=40, w=16 gives
	// len1 = ⌈40·8 / log2(16)⌉ = 80, so len1·log2(w) = 320 bits — well
	// over the 128-bit budget. All other pre-guard conditions pass.
	if _, err := NewWOTSPlusCParams(16, 40, 16, 0, 1, 32); err == nil {
		t.Fatal("NewWOTSPlusCParams accepted params with len1·log2(w) > 8·N")
	}
	// Right at the boundary: (n=16, m=16, w=16) gives len1·log2(w) =
	// 32·4 = 128 = 8·N — must still be accepted.
	if _, err := NewWOTSPlusCParams(16, 16, 16, 0, 240, 32); err != nil {
		t.Fatalf("NewWOTSPlusCParams rejected boundary params: %v", err)
	}
}

func TestWOTSPlusCRoundTrip(t *testing.T) {
	p := testParams()
	// Small-grind parameters so the counter search terminates quickly:
	// n=m=16, w=16, len1=32. Pick z=0, S = 32·(16-1)/2 = 240 (the
	// expected value for uniform random digits). rBits=32.
	wp, err := NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		t.Fatal(err)
	}
	if wp.SigSize() != wp.Ell*wp.N+4 {
		t.Fatalf("sig size: got %d want %d", wp.SigSize(), wp.Ell*wp.N+4)
	}
	sk := bytes.Repeat([]byte{0xAB}, 16)
	msg := bytes.Repeat([]byte{0x33}, 16)
	base := wotsBase()

	sig, err := wp.WOTSPlusCSign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != wp.SigSize() {
		t.Fatalf("sig size: got %d want %d", len(sig), wp.SigSize())
	}
	// PK recovered from a valid sig under the same base ADRS must be
	// stable across re-verification.
	pk1, err := wp.WOTSPlusCPKFromSig(p, msg, sig, base)
	if err != nil {
		t.Fatal(err)
	}
	pk2, err := wp.WOTSPlusCPKFromSig(p, msg, sig, base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pk1, pk2) {
		t.Fatal("WOTS+C: verify is non-deterministic")
	}
}

func TestWOTSPlusCTamperDetected(t *testing.T) {
	p := testParams()
	wp, err := NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		t.Fatal(err)
	}
	sk := bytes.Repeat([]byte{0xAB}, 16)
	msg := bytes.Repeat([]byte{0x33}, 16)
	base := wotsBase()
	sig, err := wp.WOTSPlusCSign(p, sk, msg, base)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupting the counter must cause verify to fail (predicate fails
	// or digits differ in the first positions).
	bad := append([]byte(nil), sig...)
	bad[len(bad)-1] ^= 0xff
	if _, err := wp.WOTSPlusCPKFromSig(p, msg, bad, base); err == nil {
		// It is possible (astronomically unlikely at rBits=32) that the
		// flipped counter still satisfies the predicate, in which case
		// the recovered pk just differs. Accept either outcome.
		pkOrig, _ := wp.WOTSPlusCPKFromSig(p, msg, sig, base)
		pkBad, _ := wp.WOTSPlusCPKFromSig(p, msg, bad, base)
		if bytes.Equal(pkOrig, pkBad) {
			t.Fatal("WOTS+C: counter flip produced identical pk")
		}
	}
}

// TestWotscVectors walks every committed KAT in test-vectors/wotsc.json.
func TestWotscVectors(t *testing.T) {
	f := loadWotscVectors(t)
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
			case "basew":
				var c basewCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode basew: %v", err)
				}
				in, err := hex.DecodeString(c.InputHex)
				if err != nil {
					t.Fatalf("input hex: %v", err)
				}
				got := baseW(in, c.W, c.Out)
				if len(got) != len(c.ExpectedDigits) {
					t.Fatalf("digit count: got %d want %d", len(got), len(c.ExpectedDigits))
				}
				for i, want := range c.ExpectedDigits {
					if got[i] != want {
						t.Fatalf("baseW[%d]: got %x want %x", i, got[i], want)
					}
				}
			case "wotsplusc_sizes":
				var c wotsplusCSizesCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode sizes: %v", err)
				}
				wp, err := NewWOTSPlusCParams(c.N, c.M, c.W, c.Z, c.S, c.RBits)
				if err != nil {
					t.Fatal(err)
				}
				if wp.Ell != c.ExpectedEll {
					t.Fatalf("ell: got %d want %d", wp.Ell, c.ExpectedEll)
				}
				if wp.SigSize() != c.ExpectedSigSize {
					t.Fatalf("sig size: got %d want %d", wp.SigSize(), c.ExpectedSigSize)
				}
			case "wotstw_roundtrip":
				var c wotstwRoundtripCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode wotstw_roundtrip: %v", err)
				}
				p := &hash.Params{N: c.N, PKSeed: hexDecode(t, c.PKSeedHex)}
				wp := NewWOTSTWParams(c.N, c.M, c.W)
				base := c.ADRS.rebuild(t)
				sk := hexDecode(t, c.SKSeedHex)
				msg := hexDecode(t, c.MsgHex)
				gotPK := wp.WOTSGenPK(p, sk, base)
				if want := hexDecode(t, c.ExpectedPKHex); !bytes.Equal(gotPK, want) {
					t.Fatalf("pk: got %x want %x", gotPK, want)
				}
				gotSig, err := wp.WOTSSign(p, sk, msg, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := hexDecode(t, c.ExpectedSigHex); !bytes.Equal(gotSig, want) {
					t.Fatalf("sig: got %x want %x", gotSig, want)
				}
			case "wotsplusc_roundtrip":
				var c wotsplusCRoundtripCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode wotsplusc_roundtrip: %v", err)
				}
				p := &hash.Params{N: c.N, PKSeed: hexDecode(t, c.PKSeedHex)}
				wp, err := NewWOTSPlusCParams(c.N, c.M, c.W, c.Z, c.S, c.RBits)
				if err != nil {
					t.Fatal(err)
				}
				base := c.ADRS.rebuild(t)
				sk := hexDecode(t, c.SKSeedHex)
				msg := hexDecode(t, c.MsgHex)
				gotPK := wp.WOTSGenPK(p, sk, base)
				if want := hexDecode(t, c.ExpectedPKHex); !bytes.Equal(gotPK, want) {
					t.Fatalf("pk: got %x want %x", gotPK, want)
				}
				gotSig, err := wp.WOTSPlusCSign(p, sk, msg, base)
				if err != nil {
					t.Fatal(err)
				}
				if want := hexDecode(t, c.ExpectedSigHex); !bytes.Equal(gotSig, want) {
					t.Fatalf("sig: got %x want %x", gotSig, want)
				}
			case "counter_be_pack":
				var c counterBEPackCase
				if err := json.Unmarshal(raw, &c); err != nil {
					t.Fatalf("decode counter_be_pack: %v", err)
				}
				ctrBytes := (c.RBits + 7) / 8
				got := hash.ToByteBE(c.Counter, ctrBytes)
				want := hexDecode(t, c.ExpectedBytesHex)
				if !bytes.Equal(got, want) {
					t.Fatalf("ToByteBE(%#x, %d): got %x want %x",
						c.Counter, ctrBytes, got, want)
				}
			default:
				t.Fatalf("unknown kind %q", head.Kind)
			}
		})
	}
}
