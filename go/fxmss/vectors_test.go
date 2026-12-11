package fxmss

import (
	"bytes"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

type vecCase struct {
	testvectors.Case
	PKSeed     string `json:"pk_seed"`
	SKSeed     string `json:"sk_seed"`
	TreeShape  uint8  `json:"tree_shape"`
	TreeDepth  uint8  `json:"tree_depth"`
	NodeIndex  uint64 `json:"node_index"`
	NodeHeight uint8  `json:"node_height"`
	LeafIndex  uint64 `json:"leaf_index"`
	LeafHeight uint8  `json:"leaf_height"`
	Digest     string `json:"digest"`
	Signature  string `json:"signature"`
	Root       string `json:"root"`
	Expected   string `json:"expected"`
}

func TestVectors(t *testing.T) {
	for _, raw := range testvectors.Cases(t, "fxmss") {
		var c vecCase
		testvectors.Decode(t, raw, &c)
		t.Run(c.Name, func(t *testing.T) {
			ctx := hash.NewCtx(testvectors.Hex(t, c.PKSeed))
			sk := testvectors.Hex(t, c.SKSeed)
			switch c.Kind {
			case "root":
				got := Node(ctx, sk, 0, Height, c.TreeShape, c.TreeDepth)
				if want := testvectors.Hex(t, c.Expected); !bytes.Equal(got[:], want) {
					t.Fatalf("got %x, want %x", got, want)
				}
			case "node":
				got := Node(ctx, sk, c.NodeIndex, c.NodeHeight, c.TreeShape, c.TreeDepth)
				if want := testvectors.Hex(t, c.Expected); !bytes.Equal(got[:], want) {
					t.Fatalf("got %x, want %x", got, want)
				}
			case "sign":
				d := testvectors.Hex(t, c.Digest)
				sig, err := Sign(ctx, d, sk, c.LeafIndex, c.LeafHeight, c.TreeShape, c.TreeDepth)
				if err != nil || !bytes.Equal(sig, testvectors.Hex(t, c.Signature)) {
					t.Fatalf("signature mismatch (%v)", err)
				}
				root, ok := PubkeyFromSig(ctx, c.LeafIndex, c.LeafHeight, sig, d)
				if want := testvectors.Hex(t, c.Root); !ok || !bytes.Equal(root[:], want) {
					t.Fatalf("recovered root %x, want %x", root, want)
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}
