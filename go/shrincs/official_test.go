package shrincs

import (
	"bytes"
	"strconv"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

// TestOfficialVectors checks the implementation against every vector file
// the SHRINCS BIP publishes. A new file upstream fails the test until it is
// handled here.
func TestOfficialVectors(t *testing.T) {
	for _, name := range testvectors.OfficialNames(t) {
		t.Run(name, func(t *testing.T) {
			switch name {
			case "keygen":
				officialKeygen(t)
			case "signatures_valid":
				officialValid(t)
			case "signatures_invalid":
				officialInvalid(t)
			default:
				t.Fatalf("BIP vector file %s.csv is not handled", name)
			}
		})
	}
}

func officialKeygen(t *testing.T) {
	rows := testvectors.Official(t, "keygen", []string{"seed", "structure", "seckey", "pubkey"})
	for i, r := range rows {
		st := testvectors.Hex(t, r[1])
		if len(st) != 2 {
			t.Fatalf("row %d: structure %s", i, r[1])
		}
		sk, pk, err := Keygen(testvectors.Hex(t, r[0]), Structure{st[0], st[1]})
		if err != nil {
			t.Fatalf("row %d (structure %s): %v", i, r[1], err)
		}
		if !bytes.Equal(sk, testvectors.Hex(t, r[2])) {
			t.Errorf("row %d (structure %s): seckey mismatch", i, r[1])
		}
		if !bytes.Equal(pk, testvectors.Hex(t, r[3])) {
			t.Errorf("row %d (structure %s): pubkey mismatch", i, r[1])
		}
	}
}

// optionalCells decodes the opt_rand and state_ctr columns, where an empty
// cell means absent.
func optionalCells(t *testing.T, optRand, stateCtr string) ([]byte, *uint64) {
	t.Helper()
	var opt []byte
	if optRand != "" {
		opt = testvectors.Hex(t, optRand)
	}
	if stateCtr == "" {
		return opt, nil
	}
	ctr, err := strconv.ParseUint(stateCtr, 10, 64)
	if err != nil {
		t.Fatalf("state_ctr %q: %v", stateCtr, err)
	}
	return opt, &ctr
}

func officialValid(t *testing.T) {
	rows := testvectors.Official(t, "signatures_valid",
		[]string{"seckey", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"})
	for i, r := range rows {
		sk := testvectors.Hex(t, r[0])
		pk := testvectors.Hex(t, r[1])
		msg := testvectors.Hex(t, r[2])
		ctx := testvectors.Hex(t, r[3])
		opt, ctr := optionalCells(t, r[4], r[5])
		want := testvectors.Hex(t, r[6])

		if !bytes.Equal(PubkeyFromSeckey(sk), pk) {
			t.Errorf("row %d: pubkey mismatch", i)
		}
		sig, err := Sign(msg, ctx, sk, ctr, opt)
		if err != nil {
			t.Fatalf("row %d (state_ctr %q): %v", i, r[5], err)
		}
		if !bytes.Equal(sig, want) {
			t.Errorf("row %d (state_ctr %q): signature mismatch (len %d, want %d)", i, r[5], len(sig), len(want))
		}
		if !Verify(msg, want, ctx, pk) {
			t.Errorf("row %d (state_ctr %q): does not verify", i, r[5])
		}
	}
}

func officialInvalid(t *testing.T) {
	rows := testvectors.Official(t, "signatures_invalid",
		[]string{"comment", "pubkey", "message", "ctx", "opt_rand", "state_ctr", "signature"})
	for i, r := range rows {
		if Verify(testvectors.Hex(t, r[2]), testvectors.Hex(t, r[6]), testvectors.Hex(t, r[3]),
			testvectors.Hex(t, r[1])) {
			t.Errorf("row %d (%s): verifies", i, r[0])
		}
	}
}
