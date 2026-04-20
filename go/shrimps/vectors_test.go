package shrimps

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

// --- JSON envelope + per-case schemas -------------------------------

type shrimpsVectorsFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type shrimpsPKCase struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	SeedHex       string `json:"seed_hex"`
	NDev          uint32 `json:"n_dev"`
	NDsig         uint32 `json:"n_dsig"`
	ExpectedPKHex string `json:"expected_pk_hex"`
}

type shrimpsCompactRoundtripCase struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	SeedHex         string `json:"seed_hex"`
	NDev            uint32 `json:"n_dev"`
	NDsig           uint32 `json:"n_dsig"`
	DeviceCounter   uint64 `json:"device_counter"`
	MsgHex          string `json:"msg_hex"`
	ExpectedBodyHex string `json:"expected_body_hex"`
}

type shrimpsFallbackRoundtripCase struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	SeedHex         string `json:"seed_hex"`
	NDev            uint32 `json:"n_dev"`
	NDsig           uint32 `json:"n_dsig"`
	DeviceCounter   uint64 `json:"device_counter"`
	FallbackCounter uint64 `json:"fallback_counter"`
	MsgHex          string `json:"msg_hex"`
	ExpectedBodyHex string `json:"expected_body_hex"`
}

type shrimpsStateFileBodyCase struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	DeviceCounter   uint64 `json:"device_counter"`
	FallbackCounter uint64 `json:"fallback_counter"`
	CombinedRootHex string `json:"combined_root_hex"`
	ExpectedBodyHex string `json:"expected_body_hex"`
}

type shrimpsLengthDispatchCase struct {
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	ExpectedCompactLen   int    `json:"expected_compact_len"`
	ExpectedFallbackLen  int    `json:"expected_fallback_len"`
	ExpectedDisjoint     bool   `json:"expected_disjoint"`
	ExpectedOverheadEach int    `json:"expected_overhead_each"`
}

// --- Shared key (KAT seed) ------------------------------------------

// One Key construction per test run: paper-param keygen takes several
// seconds and is dominated by the fallback SPHINCS+ hypertree. The
// `sync.Once` guard keeps that keygen out of each subtest's wall clock.
var (
	katKeyInit sync.Once
	katKey     *Key
	katKeyErr  error
)

// fixtureSeed mirrors the seed genShrimps emits (0x7E filled 32 B).
func fixtureSeed() [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = 0x7E
	}
	return s
}

const fixtureNDev uint32 = 2
const fixtureNDsig uint32 = 2

func sharedKATKey(t *testing.T) *Key {
	t.Helper()
	katKeyInit.Do(func() {
		seed := fixtureSeed()
		// DeviceID matches genShrimps: "genvectors".
		katKey, katKeyErr = NewKey(context.Background(), seed, "genvectors", nil, fixtureNDev, fixtureNDsig)
	})
	if katKeyErr != nil {
		t.Fatalf("KAT key construction: %v", katKeyErr)
	}
	return katKey
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

// --- Dispatcher -----------------------------------------------------

func TestSHRIMPSVectors(t *testing.T) {
	var f shrimpsVectorsFile
	testvectors.Unmarshal(t, "shrimps", &f)
	if f.Primitive != "shrimps" {
		t.Fatalf("primitive field: got %q want shrimps", f.Primitive)
	}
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
			case "shrimps_pk":
				var c shrimpsPKCase
				mustUnmarshal(t, raw, &c)
				assertFixtureSeed(t, c.SeedHex)
				if c.NDev != fixtureNDev || c.NDsig != fixtureNDsig {
					t.Fatalf("NDev/NDsig drift: got (%d,%d) want (%d,%d)",
						c.NDev, c.NDsig, fixtureNDev, fixtureNDsig)
				}
				k := sharedKATKey(t)
				if want := decodeHex(t, c.ExpectedPKHex); !bytes.Equal(k.PublicKey[:], want) {
					t.Fatalf("PK: got %x want %x", k.PublicKey[:], want)
				}

			case "shrimps_compact_roundtrip":
				var c shrimpsCompactRoundtripCase
				mustUnmarshal(t, raw, &c)
				assertFixtureSeed(t, c.SeedHex)
				k := sharedKATKey(t)
				k.DeviceCounter = c.DeviceCounter
				k.FallbackCtr = 0
				sig, err := k.Sign(t.Context(), decodeHex(t, c.MsgHex))
				if err != nil {
					t.Fatal(err)
				}
				if sig.UsesFallback {
					t.Fatal("expected compact sig, got fallback")
				}
				if want := decodeHex(t, c.ExpectedBodyHex); !bytes.Equal(sig.Body, want) {
					t.Fatalf("Body mismatch: got %x want %x", sig.Body, want)
				}

			case "shrimps_fallback_roundtrip":
				var c shrimpsFallbackRoundtripCase
				mustUnmarshal(t, raw, &c)
				assertFixtureSeed(t, c.SeedHex)
				k := sharedKATKey(t)
				k.DeviceCounter = c.DeviceCounter
				k.FallbackCtr = c.FallbackCounter
				sig, err := k.Sign(t.Context(), decodeHex(t, c.MsgHex))
				if err != nil {
					t.Fatal(err)
				}
				if !sig.UsesFallback {
					t.Fatal("expected fallback sig, got compact")
				}
				if want := decodeHex(t, c.ExpectedBodyHex); !bytes.Equal(sig.Body, want) {
					t.Fatalf("Body mismatch: got %x want %x", sig.Body, want)
				}

			case "shrimps_state_file_body":
				var c shrimpsStateFileBodyCase
				mustUnmarshal(t, raw, &c)
				combined := decodeHex(t, c.CombinedRootHex)
				want := decodeHex(t, c.ExpectedBodyHex)
				got := make([]byte, 0, 32)
				got = appendUint64BE(got, c.DeviceCounter)
				got = appendUint64BE(got, c.FallbackCounter)
				got = append(got, combined...)
				if !bytes.Equal(got, want) {
					t.Fatalf("state-file body: got %x want %x", got, want)
				}

			case "shrimps_length_dispatch":
				var c shrimpsLengthDispatchCase
				mustUnmarshal(t, raw, &c)
				if c.ExpectedCompactLen == c.ExpectedFallbackLen && c.ExpectedDisjoint {
					t.Fatal("fixture self-contradicts: marked disjoint but lengths equal")
				}
				if c.ExpectedCompactLen != c.ExpectedFallbackLen && !c.ExpectedDisjoint {
					t.Fatal("fixture self-contradicts: lengths differ but marked not disjoint")
				}
				if c.ExpectedOverheadEach != shrimpsN {
					t.Fatalf("overhead: got %d want %d", c.ExpectedOverheadEach, shrimpsN)
				}

			default:
				t.Fatalf("unknown case kind %q", head.Kind)
			}
		})
	}
}

// --- helpers --------------------------------------------------------

func assertFixtureSeed(t *testing.T, seedHex string) {
	t.Helper()
	b := decodeHex(t, seedHex)
	if len(b) != 32 {
		t.Fatalf("seed length: got %d want 32", len(b))
	}
	fixture := fixtureSeed()
	if !bytes.Equal(b, fixture[:]) {
		t.Fatal("seed drift vs fixture — this test expects the genvectors seed")
	}
}

func mustUnmarshal(t *testing.T, raw json.RawMessage, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode: %v", err)
	}
}

func appendUint64BE(buf []byte, c uint64) []byte {
	var tmp [8]byte
	tmp[0] = byte(c >> 56)
	tmp[1] = byte(c >> 48)
	tmp[2] = byte(c >> 40)
	tmp[3] = byte(c >> 32)
	tmp[4] = byte(c >> 24)
	tmp[5] = byte(c >> 16)
	tmp[6] = byte(c >> 8)
	tmp[7] = byte(c)
	return append(buf, tmp[:]...)
}
