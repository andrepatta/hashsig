package shrincs

import (
	"bytes"
	"errors"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

type vecCase struct {
	testvectors.Case
	Seed        string  `json:"seed"`
	SfStructure string  `json:"sf_structure"`
	Seckey      *string `json:"seckey"`
	Pubkey      *string `json:"pubkey"`
	Error       *string `json:"error"`
	StateCtr    *uint64 `json:"state_ctr"`
	LeafIndex   *uint64 `json:"leaf_index"`
	LeafHeight  *uint8  `json:"leaf_height"`
	Message     string  `json:"message"`
	Ctx         string  `json:"ctx"`
	OptRand     *string `json:"opt_rand"`
	Signature   *string `json:"signature"`
	Expected    bool    `json:"expected"`
}

// errByName maps the BIP error names used in the vectors.
var errByName = map[string]error{
	"InvalidFxmssStructure": ErrInvalidStructure,
	"ContextTooLong":        ErrContextTooLong,
	"WotsCGrindExhausted":   ErrGrindExhausted,
}

func structure(t *testing.T, h string) Structure {
	b := testvectors.Hex(t, h)
	return Structure{b[0], b[1]}
}

func TestVectors(t *testing.T) {
	seen := map[string]int{}
	for _, raw := range testvectors.Cases(t, "shrincs") {
		var c vecCase
		testvectors.Decode(t, raw, &c)
		seen[c.Kind]++
		t.Run(c.Name, func(t *testing.T) {
			switch c.Kind {
			case "keygen":
				sk, pk, err := Keygen(testvectors.Hex(t, c.Seed), structure(t, c.SfStructure))
				if c.Error != nil {
					if want := errByName[*c.Error]; !errors.Is(err, want) {
						t.Fatalf("err = %v, want %s", err, *c.Error)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(sk, testvectors.Hex(t, *c.Seckey)) {
					t.Fatalf("seckey %x, want %s", sk, *c.Seckey)
				}
				if !bytes.Equal(pk, testvectors.Hex(t, *c.Pubkey)) {
					t.Fatalf("pubkey %x, want %s", pk, *c.Pubkey)
				}
				if err := ValidateSecretKey(sk); err != nil {
					t.Fatalf("ValidateSecretKey: %v", err)
				}
			case "leaf_select":
				idx, h, ok := SfLeafSelect(structure(t, c.SfStructure), c.StateCtr)
				if ok != (c.LeafIndex != nil) {
					t.Fatalf("ok = %v, want %v", ok, c.LeafIndex != nil)
				}
				if ok && (idx != *c.LeafIndex || h != *c.LeafHeight) {
					t.Fatalf("got (%d, %d), want (%d, %d)", idx, h, *c.LeafIndex, *c.LeafHeight)
				}
			case "sign":
				var opt []byte
				if c.OptRand != nil {
					opt = testvectors.Hex(t, *c.OptRand)
				}
				msg := testvectors.Hex(t, c.Message)
				ctx := testvectors.Hex(t, c.Ctx)
				sig, err := Sign(msg, ctx, testvectors.Hex(t, *c.Seckey), c.StateCtr, opt)
				if c.Error != nil {
					if want := errByName[*c.Error]; !errors.Is(err, want) {
						t.Fatalf("err = %v, want %s", err, *c.Error)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(sig, testvectors.Hex(t, *c.Signature)) {
					t.Fatalf("signature mismatch (len %d, want %d)", len(sig), len(*c.Signature)/2)
				}
				if !Verify(msg, sig, ctx, testvectors.Hex(t, *c.Pubkey)) {
					t.Fatal("signature does not verify")
				}
			case "verify":
				got := Verify(testvectors.Hex(t, c.Message), testvectors.Hex(t, *c.Signature),
					testvectors.Hex(t, c.Ctx), testvectors.Hex(t, *c.Pubkey))
				if got != c.Expected {
					t.Fatalf("Verify = %v, want %v", got, c.Expected)
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
	for _, k := range []string{"keygen", "leaf_select", "sign", "verify"} {
		if seen[k] == 0 {
			t.Errorf("no %s cases exercised", k)
		}
	}
}
