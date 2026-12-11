package hash

import (
	"bytes"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/testvectors"
)

var constants = map[string]int{
	"WOTS_C_CHAIN_BITS":             WotsCChainBits,
	"WOTS_TW_CHAIN_BITS":            WotsTwChainBits,
	"SPHX_LAYER_COUNT":              SphxLayerCount,
	"SPHX_XMSS_HEIGHT":              SphxXmssHeight,
	"SPHX_FORS_HEIGHT":              SphxForsHeight,
	"SPHX_FORS_COUNT":               SphxForsCount,
	"FXMSS_HEIGHT":                  FxmssHeight,
	"BXMSS_MAX_DEPTH":               BxmssMaxDepth,
	"FXMSS_INDEX_BITS":              FxmssIndexBits,
	"WOTS_TW_CHAIN_COUNT1":          WotsTwChainCount1,
	"WOTS_TW_CHECKSUM_MAX":          WotsTwChecksumMax,
	"WOTS_TW_CHAIN_COUNT2":          WotsTwChainCount2,
	"WOTS_TW_CHAIN_COUNT":           WotsTwChainCount,
	"WOTS_TW_CHAINS_SIZE":           WotsTwChainsSize,
	"WOTS_C_CHAIN_COUNT":            WotsCChainCount,
	"WOTS_C_CHAINS_SIZE":            WotsCChainsSize,
	"WOTS_C_CONSTANT_SUM":           WotsCConstantSum,
	"SPHX_XMSS_SIGNATURE_SIZE":      SphxXmssSignatureSize,
	"HYPERTREE_SIGNATURE_SIZE":      HypertreeSignatureSize,
	"FXMSS_SIGNATURE_SIZE_MIN":      FxmssSignatureSizeMin,
	"FXMSS_SIGNATURE_SIZE_MAX":      FxmssSignatureSizeMax,
	"SHRINCS_SF_SIGNATURE_SIZE_MIN": ShrincsSfSignatureSizeMin,
	"SHRINCS_SF_SIGNATURE_SIZE_MAX": ShrincsSfSignatureSizeMax,
	"FORS_DIGEST_SIZE":              ForsDigestSize,
	"FORS_SIGNATURE_SIZE":           ForsSignatureSize,
	"SPHX_TREE_INDEX_BITS":          SphxTreeIndexBits,
	"SPHX_DIGEST_TREE_INDEX_SIZE":   SphxDigestTreeIndexSize,
	"SPHX_DIGEST_LEAF_INDEX_SIZE":   SphxDigestLeafIndexSize,
	"SPHX_DIGEST_PREFIX_SIZE":       SphxDigestPrefixSize,
	"SPHX_SIGNATURE_SIZE":           SphxSignatureSize,
	"SHRINCS_SL_SIGNATURE_SIZE":     ShrincsSlSignatureSize,
	"FXMSS_SHAPE_UNBALANCED":        FxmssShapeUnbalanced,
	"FXMSS_SHAPE_BALANCED":          FxmssShapeBalanced,
	"SL_WOTS_TW_HASH":               SlWotsTwHash,
	"SL_WOTS_TW_PK":                 SlWotsTwPk,
	"SL_XMSS_TREE":                  SlXmssTree,
	"SL_FORS_TREE":                  SlForsTree,
	"SL_FORS_ROOTS":                 SlForsRoots,
	"SL_WOTS_TW_PRF":                SlWotsTwPrf,
	"SL_FORS_PRF":                   SlForsPrf,
	"SF_WOTS_C_HASH":                SfWotsCHash,
	"SF_WOTS_C_PK":                  SfWotsCPk,
	"SF_FXMSS_TREE":                 SfFxmssTree,
	"SF_WOTS_C_PRF":                 SfWotsCPrf,
	"SF_WOTS_C_GRIND":               SfWotsCGrind,
}

func TestConstantsVectors(t *testing.T) {
	cases := testvectors.Cases(t, "constants")
	if len(cases) != len(constants) {
		t.Fatalf("vector file has %d constants, Go table has %d", len(cases), len(constants))
	}
	for _, raw := range cases {
		var c struct {
			Name  string `json:"name"`
			Value int    `json:"value"`
		}
		testvectors.Decode(t, raw, &c)
		got, ok := constants[c.Name]
		if !ok {
			t.Errorf("%s: missing in Go", c.Name)
			continue
		}
		if got != c.Value {
			t.Errorf("%s = %d, want %d", c.Name, got, c.Value)
		}
	}
}

type hashCase struct {
	testvectors.Case
	X          string                 `json:"x"`
	B          int                    `json:"b"`
	OutLen     int                    `json:"out_len"`
	Type       string                 `json:"type"`
	Fields     map[string]json.Number `json:"fields"`
	PKSeed     string                 `json:"pk_seed"`
	SKSeed     string                 `json:"sk_seed"`
	SKPRF      string                 `json:"sk_prf"`
	ADRS       string                 `json:"adrs"`
	M          string                 `json:"m"`
	Digest     string                 `json:"digest"`
	Counter    uint16                 `json:"counter"`
	Key        string                 `json:"key"`
	Message    string                 `json:"message"`
	OptRand    string                 `json:"opt_rand"`
	R          string                 `json:"R"`
	Root       string                 `json:"root"`
	LeafHeight uint8                  `json:"leaf_height"`
	LeafIndex  uint64                 `json:"leaf_index"`
	Expected   json.RawMessage        `json:"expected"`
}

func (c *hashCase) adrs(t *testing.T) ADRS {
	var a ADRS
	b := testvectors.Hex(t, c.ADRS)
	if len(b) != ADRSSize {
		t.Fatalf("%s: adrs length %d", c.Name, len(b))
	}
	copy(a[:], b)
	return a
}

func (c *hashCase) wantHex(t *testing.T) []byte {
	var s string
	if err := json.Unmarshal(c.Expected, &s); err != nil {
		t.Fatalf("%s: expected is not a hex string", c.Name)
	}
	return testvectors.Hex(t, s)
}

func num(t *testing.T, m map[string]json.Number, k string) uint64 {
	v, err := strconv.ParseUint(m[k].String(), 10, 64)
	if err != nil {
		t.Fatalf("field %s: %v", k, err)
	}
	return v
}

func adrsFromFields(t *testing.T, typ string, f map[string]json.Number) ADRS {
	u32 := func(_ map[string]json.Number, k string) uint32 { return uint32(num(t, f, k)) }
	h := uint8(num(t, f, "height"))
	idx := num(t, f, "index")
	switch typ {
	case "WotsTwHash":
		return WotsTwHash(h, idx, u32(f, "keypair_index"), u32(f, "chain_index"), u32(f, "hash_index"))
	case "WotsTwPrf":
		return WotsTwPrf(h, idx, u32(f, "keypair_index"), u32(f, "chain_index"))
	case "WotsTwPk":
		return WotsTwPk(h, idx, u32(f, "keypair_index"))
	case "XmssTree":
		return XmssTree(h, idx, u32(f, "tree_height"), u32(f, "tree_index"))
	case "ForsTree":
		return ForsTree(h, idx, u32(f, "keypair_index"), u32(f, "tree_height"), u32(f, "tree_index"))
	case "ForsRoots":
		return ForsRoots(h, idx, u32(f, "keypair_index"))
	case "ForsPrf":
		return ForsPrf(h, idx, u32(f, "keypair_index"), u32(f, "tree_index"))
	case "WotsCHash":
		return WotsCHash(h, idx, u32(f, "chain_index"), u32(f, "hash_index"))
	case "WotsCPrf":
		return WotsCPrf(h, idx, uint8(u32(f, "tree_shape")), uint8(u32(f, "tree_depth")), u32(f, "chain_index"))
	case "WotsCPk":
		return WotsCPk(h, idx)
	case "WotsCGrind":
		return WotsCGrind(h, idx)
	case "FxmssTree":
		return FxmssTree(h, idx)
	}
	t.Fatalf("unknown ADRS type %s", typ)
	return ADRS{}
}

func TestHashVectors(t *testing.T) {
	seen := map[string]int{}
	for _, raw := range testvectors.Cases(t, "hash") {
		var c hashCase
		testvectors.Decode(t, raw, &c)
		seen[c.Kind]++
		t.Run(c.Name, func(t *testing.T) {
			var got []byte
			switch c.Kind {
			case "base_2b":
				var want []uint64
				if err := json.Unmarshal(c.Expected, &want); err != nil {
					t.Fatal(err)
				}
				gotv := Base2b(testvectors.Hex(t, c.X), c.B, c.OutLen)
				if len(gotv) != len(want) {
					t.Fatalf("len %d, want %d", len(gotv), len(want))
				}
				for i := range want {
					if gotv[i] != want[i] {
						t.Fatalf("digit %d = %d, want %d", i, gotv[i], want[i])
					}
				}
				return
			case "adrs":
				a := adrsFromFields(t, c.Type, c.Fields)
				got = a[:]
			case "F":
				n := NewCtx(testvectors.Hex(t, c.PKSeed)).F(c.adrs(t), testvectors.Hex(t, c.M))
				got = n[:]
			case "H":
				m := testvectors.Hex(t, c.M)
				n := NewCtx(testvectors.Hex(t, c.PKSeed)).H(c.adrs(t), m[:16], m[16:])
				got = n[:]
			case "T_sl":
				n := NewCtx(testvectors.Hex(t, c.PKSeed)).TSl(c.adrs(t), testvectors.Hex(t, c.M))
				got = n[:]
			case "T_sf":
				n := NewCtx(testvectors.Hex(t, c.PKSeed)).TSf(c.adrs(t), testvectors.Hex(t, c.M))
				got = n[:]
			case "T_k":
				n := NewCtx(testvectors.Hex(t, c.PKSeed)).Tk(c.adrs(t), testvectors.Hex(t, c.M))
				got = n[:]
			case "H_grind":
				n := NewCtx(testvectors.Hex(t, c.PKSeed)).HGrind(c.adrs(t), testvectors.Hex(t, c.Digest), c.Counter)
				got = n[:]
			case "PRF":
				n := NewCtx(testvectors.Hex(t, c.PKSeed)).PRF(testvectors.Hex(t, c.SKSeed), c.adrs(t))
				got = n[:]
			case "hmac_sha256":
				n := HmacSha256(testvectors.Hex(t, c.Key), testvectors.Hex(t, c.Message))
				got = n[:]
			case "PRF_msg_sl":
				n := PRFMsgSl(testvectors.Hex(t, c.SKPRF), testvectors.Hex(t, c.OptRand), testvectors.Hex(t, c.Message))
				got = n[:]
			case "PRF_msg_sf":
				n := PRFMsgSf(testvectors.Hex(t, c.SKPRF), testvectors.Hex(t, c.PKSeed), c.LeafHeight, c.LeafIndex, testvectors.Hex(t, c.Message))
				got = n[:]
			case "H_msg_sl":
				n := HMsgSl(testvectors.Hex(t, c.R), testvectors.Hex(t, c.PKSeed), testvectors.Hex(t, c.Root), testvectors.Hex(t, c.Message))
				got = n[:]
			case "H_msg_sf":
				n := HMsgSf(testvectors.Hex(t, c.R), testvectors.Hex(t, c.PKSeed), testvectors.Hex(t, c.Root), c.LeafHeight, c.LeafIndex, testvectors.Hex(t, c.Message))
				got = n[:]
			default:
				t.Fatalf("unknown kind %q", c.Kind)
			}
			if want := c.wantHex(t); !bytes.Equal(got, want) {
				t.Fatalf("got %x, want %x", got, want)
			}
		})
	}
	for _, k := range []string{"base_2b", "adrs", "F", "H", "T_sl", "T_sf", "T_k", "H_grind", "PRF",
		"hmac_sha256", "PRF_msg_sl", "PRF_msg_sf", "H_msg_sl", "H_msg_sf"} {
		if seen[k] == 0 {
			t.Errorf("no %s cases exercised", k)
		}
	}
}
