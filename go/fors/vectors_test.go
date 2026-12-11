package fors

import (
	"bytes"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

type vecCase struct {
	testvectors.Case
	PKSeed       string `json:"pk_seed"`
	SKSeed       string `json:"sk_seed"`
	NodeIndex    uint32 `json:"node_index"`
	NodeHeight   uint32 `json:"node_height"`
	Layer        uint8  `json:"layer"`
	TreeAddress  uint64 `json:"tree_address"`
	KeypairIndex uint32 `json:"keypair_index"`
	Digest       string `json:"digest"`
	Signature    string `json:"signature"`
	Pubkey       string `json:"pubkey"`
	Expected     string `json:"expected"`
}

func TestVectors(t *testing.T) {
	for _, raw := range testvectors.Cases(t, "fors") {
		var c vecCase
		testvectors.Decode(t, raw, &c)
		t.Run(c.Name, func(t *testing.T) {
			ctx := hash.NewCtx(testvectors.Hex(t, c.PKSeed))
			sk := testvectors.Hex(t, c.SKSeed)
			var got []byte
			switch c.Kind {
			case "node":
				n := Node(ctx, sk, c.NodeIndex, c.NodeHeight, c.Layer, c.TreeAddress, c.KeypairIndex)
				got = n[:]
			case "sk_gen":
				n := SkGen(ctx, sk, c.Layer, c.TreeAddress, c.KeypairIndex, c.NodeIndex)
				got = n[:]
			case "sign":
				d := testvectors.Hex(t, c.Digest)
				sig := Sign(ctx, d, sk, c.Layer, c.TreeAddress, c.KeypairIndex)
				if !bytes.Equal(sig, testvectors.Hex(t, c.Signature)) {
					t.Fatal("signature mismatch")
				}
				pk := PubkeyFromSig(ctx, sig, d, c.Layer, c.TreeAddress, c.KeypairIndex)
				if want := testvectors.Hex(t, c.Pubkey); !bytes.Equal(pk[:], want) {
					t.Fatalf("pubkey %x, want %x", pk, want)
				}
				return
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
			if want := testvectors.Hex(t, c.Expected); !bytes.Equal(got, want) {
				t.Fatalf("got %x, want %x", got, want)
			}
		})
	}
}
