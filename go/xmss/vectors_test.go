package xmss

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
	Message      string `json:"message"`
	Signature    string `json:"signature"`
	Root         string `json:"root"`
	Expected     string `json:"expected"`
}

func TestVectors(t *testing.T) {
	for _, raw := range testvectors.Cases(t, "xmss") {
		var c vecCase
		testvectors.Decode(t, raw, &c)
		t.Run(c.Name, func(t *testing.T) {
			ctx := hash.NewCtx(testvectors.Hex(t, c.PKSeed))
			sk := testvectors.Hex(t, c.SKSeed)
			switch c.Kind {
			case "node":
				got := Node(ctx, sk, c.NodeIndex, c.NodeHeight, c.Layer, c.TreeAddress)
				if want := testvectors.Hex(t, c.Expected); !bytes.Equal(got[:], want) {
					t.Fatalf("got %x, want %x", got, want)
				}
			case "sign":
				msg := testvectors.Hex(t, c.Message)
				root := testvectors.Hex(t, c.Root)
				sig, r := SignWithRoot(ctx, msg, sk, c.KeypairIndex, c.Layer, c.TreeAddress)
				if !bytes.Equal(sig, testvectors.Hex(t, c.Signature)) {
					t.Fatal("signature mismatch")
				}
				if !bytes.Equal(r[:], root) {
					t.Fatal("root mismatch")
				}
				rec := PubkeyFromSig(ctx, c.KeypairIndex, sig, msg, c.Layer, c.TreeAddress)
				if !bytes.Equal(rec[:], root) {
					t.Fatal("recovered root mismatch")
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}
