package wotsc

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

type vecCase struct {
	testvectors.Case
	PKSeed     string          `json:"pk_seed"`
	SKSeed     string          `json:"sk_seed"`
	Digest     string          `json:"digest"`
	NodeHeight uint8           `json:"node_height"`
	NodeIndex  uint64          `json:"node_index"`
	TreeShape  uint8           `json:"tree_shape"`
	TreeDepth  uint8           `json:"tree_depth"`
	Counter    uint16          `json:"counter"`
	Indexes    []uint32        `json:"indexes"`
	Pubkey     string          `json:"pubkey"`
	Signature  string          `json:"signature"`
	Expected   json.RawMessage `json:"expected"`
}

func eqIdx(t *testing.T, got, want []uint32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("len %d, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("index %d = %d, want %d", i, got[i], want[i])
		}
	}
}

func TestVectors(t *testing.T) {
	for _, raw := range testvectors.Cases(t, "wotsc") {
		var c vecCase
		testvectors.Decode(t, raw, &c)
		t.Run(c.Name, func(t *testing.T) {
			ctx := hash.NewCtx(testvectors.Hex(t, c.PKSeed))
			digest := testvectors.Hex(t, c.Digest)
			switch c.Kind {
			case "map_digest":
				var want []uint32
				if err := json.Unmarshal(c.Expected, &want); err != nil {
					t.Fatal(err)
				}
				got, ok := MapDigest(ctx, digest, c.NodeHeight, c.NodeIndex, c.Counter)
				if ok != (want != nil) {
					t.Fatalf("ok = %v, want %v", ok, want != nil)
				}
				if ok {
					eqIdx(t, got, want)
				}
			case "sign":
				sk := testvectors.Hex(t, c.SKSeed)
				ctr, idx, err := GrindToConstantSum(ctx, digest, c.NodeHeight, c.NodeIndex)
				if err != nil || ctr != c.Counter {
					t.Fatalf("counter %d (%v), want %d", ctr, err, c.Counter)
				}
				eqIdx(t, idx, c.Indexes)
				pk := PubkeyGen(ctx, sk, c.NodeHeight, c.NodeIndex, c.TreeShape, c.TreeDepth)
				if want := testvectors.Hex(t, c.Pubkey); !bytes.Equal(pk[:], want) {
					t.Fatalf("pubkey %x, want %x", pk, want)
				}
				sig, err := Sign(ctx, digest, sk, c.NodeHeight, c.NodeIndex, c.TreeShape, c.TreeDepth)
				if err != nil || !bytes.Equal(sig, testvectors.Hex(t, c.Signature)) {
					t.Fatalf("signature mismatch (%v)", err)
				}
				rec, ok := PubkeyFromSig(ctx, sig, digest, c.NodeHeight, c.NodeIndex)
				if !ok || rec != pk {
					t.Fatalf("recovered pubkey mismatch")
				}
			case "pubkey_from_sig":
				var want *string
				if err := json.Unmarshal(c.Expected, &want); err != nil {
					t.Fatal(err)
				}
				got, ok := PubkeyFromSig(ctx, testvectors.Hex(t, c.Signature), digest, c.NodeHeight, c.NodeIndex)
				if ok != (want != nil) {
					t.Fatalf("ok = %v, want %v", ok, want != nil)
				}
				if ok && !bytes.Equal(got[:], testvectors.Hex(t, *want)) {
					t.Fatalf("pubkey mismatch")
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}
