package slhdsa

import (
	"bytes"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

type vecCase struct {
	testvectors.Case
	R          string  `json:"R"`
	PKSeed     string  `json:"pk_seed"`
	Root       string  `json:"root"`
	Message    string  `json:"message"`
	ForsDigest string  `json:"fors_digest"`
	TreeIndex  uint64  `json:"tree_index"`
	LeafIndex  uint32  `json:"leaf_index"`
	SKSeed     string  `json:"sk_seed"`
	SKPRF      string  `json:"sk_prf"`
	SlRoot     string  `json:"sl_root"`
	Ctx        string  `json:"ctx"`
	OptRand    *string `json:"opt_rand"`
	Signature  string  `json:"signature"`
}

func TestVectors(t *testing.T) {
	for _, raw := range testvectors.Cases(t, "slhdsa") {
		var c vecCase
		testvectors.Decode(t, raw, &c)
		t.Run(c.Name, func(t *testing.T) {
			switch c.Kind {
			case "digest_message":
				fd, ti, li := DigestMessage(testvectors.Hex(t, c.R), testvectors.Hex(t, c.PKSeed),
					testvectors.Hex(t, c.Root), testvectors.Hex(t, c.Message))
				if !bytes.Equal(fd, testvectors.Hex(t, c.ForsDigest)) || ti != c.TreeIndex || li != c.LeafIndex {
					t.Fatalf("got (%x, %d, %d), want (%s, %d, %d)", fd, ti, li, c.ForsDigest, c.TreeIndex, c.LeafIndex)
				}
			case "sign":
				var opt []byte
				if c.OptRand != nil {
					opt = testvectors.Hex(t, *c.OptRand)
				}
				msg := testvectors.Hex(t, c.Message)
				ctx := testvectors.Hex(t, c.Ctx)
				pkSeed := testvectors.Hex(t, c.PKSeed)
				slRoot := testvectors.Hex(t, c.SlRoot)
				sig, err := Sign(msg, ctx, testvectors.Hex(t, c.SKSeed), testvectors.Hex(t, c.SKPRF), pkSeed, slRoot, opt)
				if err != nil || !bytes.Equal(sig, testvectors.Hex(t, c.Signature)) {
					t.Fatalf("signature mismatch (%v)", err)
				}
				if !Verify(msg, sig, ctx, pkSeed, slRoot) {
					t.Fatal("signature does not verify")
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}
