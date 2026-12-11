package wotstw

import (
	"bytes"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

type vecCase struct {
	testvectors.Case
	Message      string `json:"message"`
	Node         string `json:"node"`
	Start        uint32 `json:"start"`
	Stop         uint32 `json:"stop"`
	PKSeed       string `json:"pk_seed"`
	SKSeed       string `json:"sk_seed"`
	Layer        uint8  `json:"layer"`
	TreeAddress  uint64 `json:"tree_address"`
	KeypairIndex uint32 `json:"keypair_index"`
	ChainIndex   uint32 `json:"chain_index"`
	Pubkey       string `json:"pubkey"`
	Signature    string `json:"signature"`
}

func TestVectors(t *testing.T) {
	for _, raw := range testvectors.Cases(t, "wotstw") {
		var c vecCase
		testvectors.Decode(t, raw, &c)
		t.Run(c.Name, func(t *testing.T) {
			switch c.Kind {
			case "message_to_indexes":
				var e struct {
					Expected []uint32 `json:"expected"`
				}
				testvectors.Decode(t, raw, &e)
				got := MessageToIndexes(testvectors.Hex(t, c.Message))
				if len(got) != len(e.Expected) {
					t.Fatalf("len %d", len(got))
				}
				for i := range got {
					if got[i] != e.Expected[i] {
						t.Fatalf("index %d = %d, want %d", i, got[i], e.Expected[i])
					}
				}
			case "chain_iter":
				var e struct {
					Expected string `json:"expected"`
				}
				testvectors.Decode(t, raw, &e)
				var node hash.Node
				copy(node[:], testvectors.Hex(t, c.Node))
				ctx := hash.NewCtx(testvectors.Hex(t, c.PKSeed))
				got := ChainIter(ctx, node, c.Start, c.Stop, c.Layer, c.TreeAddress, c.KeypairIndex, c.ChainIndex)
				if want := testvectors.Hex(t, e.Expected); !bytes.Equal(got[:], want) {
					t.Fatalf("got %x, want %x", got, want)
				}
			case "sign":
				ctx := hash.NewCtx(testvectors.Hex(t, c.PKSeed))
				sk := testvectors.Hex(t, c.SKSeed)
				msg := testvectors.Hex(t, c.Message)
				wantPK := testvectors.Hex(t, c.Pubkey)
				wantSig := testvectors.Hex(t, c.Signature)
				pk := PubkeyGen(ctx, sk, c.Layer, c.TreeAddress, c.KeypairIndex)
				if !bytes.Equal(pk[:], wantPK) {
					t.Fatalf("pubkey %x, want %x", pk, wantPK)
				}
				sig := Sign(ctx, msg, sk, c.Layer, c.TreeAddress, c.KeypairIndex)
				if !bytes.Equal(sig, wantSig) {
					t.Fatalf("signature mismatch")
				}
				rec := PubkeyFromSig(ctx, wantSig, msg, c.Layer, c.TreeAddress, c.KeypairIndex)
				if !bytes.Equal(rec[:], wantPK) {
					t.Fatalf("recovered pubkey %x, want %x", rec, wantPK)
				}
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
		})
	}
}

// TestBIPChecksumExample pins the worked example of the BIP section
// "wots_tw_message_to_indexes": the checksum 260 = 0b100000100 occupies
// the last three digits as 0001 0000 0100.
func TestBIPChecksumExample(t *testing.T) {
	msgIdx := []uint32{10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13,
		10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13}
	msg := make([]byte, 16)
	for i := range msg {
		msg[i] = byte(msgIdx[2*i]<<4 | msgIdx[2*i+1])
	}
	got := MessageToIndexes(msg)
	want := append(append([]uint32{}, msgIdx...), 1, 0, 4)
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d = %d, want %d", i, got[i], want[i])
		}
	}
}
