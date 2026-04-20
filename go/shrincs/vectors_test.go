package shrincs

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
	"github.com/andrepatta/hashsig/go/state"
)

// --- JSON envelope + per-case schemas -------------------------------

type shrincsVectorsFile struct {
	Primitive string            `json:"primitive"`
	Cases     []json.RawMessage `json:"cases"`
}

type shrincsPKCase struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	SeedHex       string `json:"seed_hex"`
	ExpectedPKHex string `json:"expected_pk_hex"`
}

type shrincsStatefulRoundtripCase struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	SeedHex         string `json:"seed_hex"`
	Counter         uint64 `json:"counter"`
	MsgHex          string `json:"msg_hex"`
	ExpectedBodyHex string `json:"expected_body_hex"`
}

type shrincsStatelessRoundtripCase struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	SeedHex         string `json:"seed_hex"`
	MsgHex          string `json:"msg_hex"`
	ExpectedBodyHex string `json:"expected_body_hex"`
}

type shrincsStateFileBodyCase struct {
	Name            string `json:"name"`
	Kind            string `json:"kind"`
	Counter         uint64 `json:"counter"`
	StfRootHex      string `json:"stf_root_hex"`
	StlRootHex      string `json:"stl_root_hex"`
	ExpectedBodyHex string `json:"expected_body_hex"`
}

type crcTrailerCase struct {
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	BodyHex            string `json:"body_hex"`
	ExpectedTrailerHex string `json:"expected_trailer_hex"`
}

type shrincsDispatchBoundaryCase struct {
	Name                   string `json:"name"`
	Kind                   string `json:"kind"`
	Q                      uint64 `json:"q"`
	StatefulBodyLen        int    `json:"stateful_body_len"`
	StatelessBodyLen       int    `json:"stateless_body_len"`
	ExpectedStatefulChosen bool   `json:"expected_stateful_chosen"`
}

// --- Shared key (KAT seed) ------------------------------------------

// The fixture pins a single seed so the StatefulKey only keygens a
// single time across the whole test file. The `sync.Once` guard keeps
// that keygen out of every subtest's wall clock.
var (
	katKeyInit sync.Once
	katKey     *StatefulKey
	katKeyErr  error
)

// fixtureSeed mirrors the seed genShrincs emits (0x42 filled 32 B).
func fixtureSeed() [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = 0x42
	}
	return s
}

func sharedKATKey(t *testing.T) *StatefulKey {
	t.Helper()
	katKeyInit.Do(func() {
		seed := fixtureSeed()
		// Paper-param keygen — ~seconds. Run under the `sync.Once` so
		// each subtest only pays its proportional share.
		katKey, katKeyErr = NewStatefulKey(context.Background(), seed, nil)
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

func TestSHRINCSVectors(t *testing.T) {
	var f shrincsVectorsFile
	testvectors.Unmarshal(t, "shrincs", &f)
	if f.Primitive != "shrincs" {
		t.Fatalf("primitive field: got %q want shrincs", f.Primitive)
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
			case "shrincs_pk":
				var c shrincsPKCase
				mustUnmarshal(t, raw, &c)
				seed := mustSeed32(t, c.SeedHex)
				fixture := fixtureSeed()
				if !bytes.Equal(seed[:], fixture[:]) {
					t.Fatalf("seed drift vs fixture — this test expects the genvectors seed")
				}
				k := sharedKATKey(t)
				if want := decodeHex(t, c.ExpectedPKHex); !bytes.Equal(k.PublicKey, want) {
					t.Fatalf("PK: got %x want %x", k.PublicKey, want)
				}

			case "shrincs_stateful_roundtrip":
				var c shrincsStatefulRoundtripCase
				mustUnmarshal(t, raw, &c)
				seed := mustSeed32(t, c.SeedHex)
				fixture := fixtureSeed()
				if !bytes.Equal(seed[:], fixture[:]) {
					t.Fatal("seed drift vs fixture")
				}
				k := sharedKATKey(t)
				k.Counter = c.Counter
				sig, err := k.Sign(t.Context(), decodeHex(t, c.MsgHex))
				if err != nil {
					t.Fatal(err)
				}
				if !sig.IsStateful() {
					t.Fatalf("expected stateful sig at q=%d, got fallback", c.Counter)
				}
				if want := decodeHex(t, c.ExpectedBodyHex); !bytes.Equal(sig.Body, want) {
					t.Fatalf("Body mismatch: got %x want %x", sig.Body, want)
				}

			case "shrincs_stateless_roundtrip":
				var c shrincsStatelessRoundtripCase
				mustUnmarshal(t, raw, &c)
				seed := mustSeed32(t, c.SeedHex)
				fixture := fixtureSeed()
				if !bytes.Equal(seed[:], fixture[:]) {
					t.Fatal("seed drift vs fixture")
				}
				k := sharedKATKey(t)
				// Force the fallback path by pushing Counter past the
				// budget — same technique genShrincs uses.
				k.Counter = NumLeaves
				sig, err := k.Sign(t.Context(), decodeHex(t, c.MsgHex))
				if err != nil {
					t.Fatal(err)
				}
				if sig.IsStateful() {
					t.Fatal("expected fallback sig, got stateful")
				}
				if want := decodeHex(t, c.ExpectedBodyHex); !bytes.Equal(sig.Body, want) {
					t.Fatalf("Body mismatch: got %x want %x", sig.Body, want)
				}

			case "shrincs_state_file_body":
				var c shrincsStateFileBodyCase
				mustUnmarshal(t, raw, &c)
				stf := decodeHex(t, c.StfRootHex)
				stl := decodeHex(t, c.StlRootHex)
				want := decodeHex(t, c.ExpectedBodyHex)
				got := make([]byte, 0, 40)
				got = appendCounterBE(got, c.Counter)
				got = append(got, stf...)
				got = append(got, stl...)
				if !bytes.Equal(got, want) {
					t.Fatalf("state-file body: got %x want %x", got, want)
				}

			case "crc_trailer":
				var c crcTrailerCase
				mustUnmarshal(t, raw, &c)
				body := decodeHex(t, c.BodyHex)
				full := state.AppendCRC(body)
				got := full[len(body):]
				want := decodeHex(t, c.ExpectedTrailerHex)
				if !bytes.Equal(got, want) {
					t.Fatalf("CRC trailer: got %x want %x", got, want)
				}

			case "shrincs_dispatch_boundary":
				var c shrincsDispatchBoundaryCase
				mustUnmarshal(t, raw, &c)
				k := sharedKATKey(t)
				if got := k.StatefulBodyLen(c.Q); got != c.StatefulBodyLen {
					t.Fatalf("StatefulBodyLen(%d): got %d want %d", c.Q, got, c.StatefulBodyLen)
				}
				if got := k.StatelessBodyLen(); got != c.StatelessBodyLen {
					t.Fatalf("StatelessBodyLen: got %d want %d", got, c.StatelessBodyLen)
				}
				if got := c.StatefulBodyLen < c.StatelessBodyLen; got != c.ExpectedStatefulChosen {
					t.Fatalf("dispatch bit for q=%d: got %v want %v", c.Q, got, c.ExpectedStatefulChosen)
				}

			default:
				t.Fatalf("unknown case kind %q", head.Kind)
			}
		})
	}
}

// --- helpers --------------------------------------------------------

func mustUnmarshal(t *testing.T, raw json.RawMessage, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode: %v", err)
	}
}

func mustSeed32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := decodeHex(t, s)
	if len(b) != 32 {
		t.Fatalf("seed length: got %d want 32", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func appendCounterBE(buf []byte, c uint64) []byte {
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
