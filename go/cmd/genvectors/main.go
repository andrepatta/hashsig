// genvectors regenerates every test-vectors/*.json file from the Go
// reference implementation. It is the canonical source for both
// hand-authored KATs (baseW, HashToSubset, Octopus paper example, etc.)
// and for deterministic roundtrip snapshots (fixed seed + inputs →
// expected public key / signature / root).
//
// Run via `make vectors` at the repo root. Running this binary does NOT
// validate against committed files — that is `make check`'s job.
//
// A diff after regeneration signals either:
//   - an intentional crypto change (review diff, commit new vectors), or
//   - a leak of non-determinism (investigate and fix; do not commit).
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"github.com/andrepatta/hashsig/go/hd"
	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/octopus"
	"github.com/andrepatta/hashsig/go/pors"
	"github.com/andrepatta/hashsig/go/shrimps"
	"github.com/andrepatta/hashsig/go/shrincs"
	"github.com/andrepatta/hashsig/go/sphincs"
	"github.com/andrepatta/hashsig/go/state"
	"github.com/andrepatta/hashsig/go/wotsc"
	"github.com/andrepatta/hashsig/go/xmss"
)

// --- JSON envelope types --------------------------------------------

type envelope struct {
	Primitive   string `json:"primitive"`
	Description string `json:"description"`
	NBytes      int    `json:"n_bytes"`
	Cases       []any  `json:"cases"`
}

// --- Repo-root helpers ---------------------------------------------

func repoRoot() string {
	_, thisFile, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "..")
}

func writeFile(name string, v any) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		log.Fatalf("%s: marshal: %v", name, err)
	}
	path := filepath.Join(repoRoot(), "test-vectors", name)
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		log.Fatalf("%s: write: %v", name, err)
	}
	fmt.Printf("wrote %s (%d bytes)\n", path, len(data)+1)
}

// --- Shared inputs -------------------------------------------------

func l1Params() *hash.Params {
	return &hash.Params{
		N:      16,
		PKSeed: repeat(0xAA, 16),
	}
}

func repeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// --- hash.json -----------------------------------------------------

func genHash() {
	p := l1Params()
	// Roundtrip: deterministic F / H / T_l / PRF / PRFmsgR / Hmsg outputs
	// for fixed inputs. These anchor the SHA-256 tweakable-hash layer so
	// any language implementation reproduces the same digests byte-exact.
	var adrs hash.ADRS
	adrs.SetLayer(2)
	adrs.SetTree(0x0123456789abcdef)
	adrs.SetType(hash.AddrTypeWOTSHash)
	adrs.SetKeyPair(7)
	adrs.SetChain(3)
	adrs.SetHash(5)
	m1 := repeat(0x42, 16)
	m2 := repeat(0x99, 16)
	skSeed := repeat(0x55, 16)
	skPRF := repeat(0x77, 16)
	opt := repeat(0x00, 16)
	msg := []byte("hashsig-tweakable-hash-kat-v1")

	fOut := p.F(adrs, m1)
	hOut := p.H(adrs, m1, m2)
	tlInputs := [][]byte{m1, m2, repeat(0xEE, 16)}
	tlOut := p.Tl(adrs, tlInputs...)
	prfOut := p.PRF(skSeed, adrs)
	const prfmsgCounter uint64 = 0
	prfmsgOut := p.PRFmsgR(skPRF, opt, msg, prfmsgCounter)
	hmsgOut := hash.Hmsg(prfmsgOut[:16], p.PKSeed, fOut, msg)

	env := envelope{
		Primitive:   "hash",
		Description: "SHA-256 tweakable hash family and ADRS compressed layout. The ADRS KAT pins the 22-byte wire layout; the tweakable-hash roundtrips pin byte-exact F/H/T_l/PRF/PRFmsgR/Hmsg outputs for fixed (pk_seed, adrs, input) triples so ports can diff against the Go reference implementation.",
		NBytes:      p.N,
		Cases: []any{
			map[string]any{
				"name":               "adrs_compressed_layer1_forstree_kp42",
				"kind":               "adrs_compress",
				"layer":              1,
				"tree":               "0000deadbeefcafe",
				"type":               3,
				"keypair":            42,
				"chain":              0,
				"hash":               0,
				"expected_bytes_hex": "010000deadbeefcafe030000002a0000000000000000",
			},
			map[string]any{
				"name":                "f_wots_hash_kp7_c3_h5",
				"kind":                "f",
				"pk_seed_hex":         hex.EncodeToString(p.PKSeed),
				"adrs":                adrsSpec(adrs),
				"input_hex":           hex.EncodeToString(m1),
				"expected_digest_hex": hex.EncodeToString(fOut),
			},
			map[string]any{
				"name":                "h_two_child",
				"kind":                "h",
				"pk_seed_hex":         hex.EncodeToString(p.PKSeed),
				"adrs":                adrsSpec(adrs),
				"left_hex":            hex.EncodeToString(m1),
				"right_hex":           hex.EncodeToString(m2),
				"expected_digest_hex": hex.EncodeToString(hOut),
			},
			map[string]any{
				"name":                "tl_three_inputs",
				"kind":                "tl",
				"pk_seed_hex":         hex.EncodeToString(p.PKSeed),
				"adrs":                adrsSpec(adrs),
				"inputs_hex":          hexList(tlInputs),
				"expected_digest_hex": hex.EncodeToString(tlOut),
			},
			map[string]any{
				"name":                "prf_sk_seed_adrs",
				"kind":                "prf",
				"pk_seed_hex":         hex.EncodeToString(p.PKSeed),
				"adrs":                adrsSpec(adrs),
				"sk_seed_hex":         hex.EncodeToString(skSeed),
				"expected_digest_hex": hex.EncodeToString(prfOut),
			},
			map[string]any{
				"name":                "prfmsgr_opt_msg_ctr0",
				"kind":                "prfmsgr",
				"sk_prf_hex":          hex.EncodeToString(skPRF),
				"opt_hex":             hex.EncodeToString(opt),
				"msg_hex":             hex.EncodeToString(msg),
				"counter":             prfmsgCounter,
				"expected_digest_hex": hex.EncodeToString(prfmsgOut),
			},
			map[string]any{
				"name":                "hmsg_r_pkseed_pkroot_msg",
				"kind":                "hmsg",
				"r_hex":               hex.EncodeToString(prfmsgOut[:16]),
				"pk_seed_hex":         hex.EncodeToString(p.PKSeed),
				"pk_root_hex":         hex.EncodeToString(fOut),
				"msg_hex":             hex.EncodeToString(msg),
				"expected_digest_hex": hex.EncodeToString(hmsgOut),
			},
		},
	}
	writeFile("hash.json", env)
}

// adrsSpec emits the 22-byte compressed wire form. Tests reconstruct the
// ADRS via hash.ADRSFromBytes, so every KAT carries the exact bytes used
// by F/H/T_l/PRF — no semantic field interpretation is needed in the JSON
// schema.
func adrsSpec(a hash.ADRS) map[string]any {
	b := a.Bytes()
	return map[string]any{"bytes_hex": hex.EncodeToString(b[:])}
}

func hexList(xs [][]byte) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = hex.EncodeToString(x)
	}
	return out
}

// --- wotsc.json ----------------------------------------------------

func genWotsc() {
	p := l1Params()
	// WOTS-TW roundtrip: paper §4 baseline (n=16, m=16, w=16).
	wtw := wotsc.NewWOTSTWParams(16, 16, 16)
	var baseTW hash.ADRS
	baseTW.SetLayer(0)
	baseTW.SetTree(0x1234567890abcdef)
	baseTW.SetKeyPair(42)
	skTW := repeat(0xCC, 16)
	msgTW := repeat(0x5A, 16)
	pkTW := wtw.WOTSGenPK(p, skTW, baseTW)
	sigTW, err := wtw.WOTSSign(p, skTW, msgTW, baseTW)
	if err != nil {
		log.Fatal(err)
	}

	// WOTS+C roundtrip: fast-grinding params (S=240, z=0, r=32).
	wpc, err := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		log.Fatal(err)
	}
	skPC := repeat(0xAB, 16)
	msgPC := repeat(0x33, 16)
	pkPC := wpc.WOTSGenPK(p, skPC, baseTW)
	sigPC, err := wpc.WOTSPlusCSign(p, skPC, msgPC, baseTW)
	if err != nil {
		log.Fatal(err)
	}

	// Counter-BE-pack cases: pin hash.ToByteBE output for each counter
	// width a shipped WOTS+C parameter set might use, so ports do not
	// off-by-one the `buf[8-ctrBytes:]` tail or mis-route the non-power-
	// of-two width (3 bytes at rBits=24) through a 4-byte path. Values
	// chosen so every byte position carries a distinct nonzero digit.
	type ctrCase struct {
		name    string
		rBits   int
		counter uint64
	}
	ctrCases := []ctrCase{
		{"counter_be_rbits1", 1, 0x01},
		{"counter_be_rbits8", 8, 0xA7},
		{"counter_be_rbits9", 9, 0x01A7},
		{"counter_be_rbits16", 16, 0xDEAD},
		{"counter_be_rbits24", 24, 0xC0FFEE},
		{"counter_be_rbits32", 32, 0x89ABCDEF},
	}

	env := envelope{
		Primitive:   "wotsc",
		Description: "WOTS-TW (§4) and WOTS+C (§5) KATs. The basew decode KAT pins the base-w digit packing; the sizes KAT asserts the signature arithmetic used downstream by XMSS leaf layout and SHRINCS/SHRIMPS budgeting; the roundtrip snapshots pin byte-exact (pk, sig) for fixed inputs; the counter_be_pack cases pin hash.ToByteBE(counter, ⌈rBits/8⌉) for every counter width WOTS+C actually uses, so cross-language ports can diff the BE counter packing in isolation.",
		NBytes:      p.N,
		Cases: []any{
			map[string]any{
				"name":             "basew_w16_32_nibbles",
				"kind":             "basew",
				"w":                16,
				"out":              32,
				"input_hex":        "123456789abcdef00011223344556677",
				"expected_digits":  []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7},
			},
			map[string]any{
				"name":              "shrincs_ots_l1_sizes",
				"kind":              "wotsplusc_sizes",
				"n":                 16,
				"m":                 9,
				"w":                 16,
				"z":                 0,
				"s":                 135,
				"r_bits":            32,
				"expected_ell":      18,
				"expected_sig_size": 292,
			},
			map[string]any{
				"name":             "wotstw_n16_m16_w16_roundtrip",
				"kind":             "wotstw_roundtrip",
				"n":                16,
				"m":                16,
				"w":                16,
				"pk_seed_hex":      hex.EncodeToString(p.PKSeed),
				"adrs":             adrsSpec(baseTW),
				"sk_seed_hex":      hex.EncodeToString(skTW),
				"msg_hex":          hex.EncodeToString(msgTW),
				"expected_pk_hex":  hex.EncodeToString(pkTW),
				"expected_sig_hex": hex.EncodeToString(sigTW),
			},
			map[string]any{
				"name":             "wotsplusc_n16_m16_w16_s240_r32_roundtrip",
				"kind":             "wotsplusc_roundtrip",
				"n":                16,
				"m":                16,
				"w":                16,
				"z":                0,
				"s":                240,
				"r_bits":            32,
				"pk_seed_hex":      hex.EncodeToString(p.PKSeed),
				"adrs":             adrsSpec(baseTW),
				"sk_seed_hex":      hex.EncodeToString(skPC),
				"msg_hex":          hex.EncodeToString(msgPC),
				"expected_pk_hex":  hex.EncodeToString(pkPC),
				"expected_sig_hex": hex.EncodeToString(sigPC),
			},
		},
	}
	for _, cc := range ctrCases {
		ctrBytes := (cc.rBits + 7) / 8
		env.Cases = append(env.Cases, map[string]any{
			"name":               cc.name,
			"kind":               "counter_be_pack",
			"r_bits":             cc.rBits,
			"counter":            cc.counter,
			"expected_bytes_hex": hex.EncodeToString(hash.ToByteBE(cc.counter, ctrBytes)),
		})
	}
	writeFile("wotsc.json", env)
}

// --- xmss.json -----------------------------------------------------

func genXmss() {
	p := l1Params()
	// Balanced XMSS with WOTS-TW leaves, height 4, signing at leaf 5.
	wtw := wotsc.NewWOTSTWParams(16, 16, 16)
	xp := xmss.XMSSParams{Height: 4, WOTS: wtw}
	var base hash.ADRS
	base.SetLayer(0)
	base.SetTree(0)
	sk := repeat(0x77, 16)
	msg := repeat(0xA5, 16)
	root, err := xp.GenPK(p, sk, base)
	if err != nil {
		log.Fatal(err)
	}
	idx := uint32(5)
	sig, err := xp.Sign(p, sk, msg, idx, base)
	if err != nil {
		log.Fatal(err)
	}

	// Unbalanced XMSS with WOTS+C leaves, N=5 leaves, signing at q=2.
	wpc, err := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		log.Fatal(err)
	}
	uxp := xmss.UXMSSParams{NumLeaves: 5, WOTS: wpc}
	uRoot, err := uxp.GenPK(p, sk, base)
	if err != nil {
		log.Fatal(err)
	}
	uSig, err := uxp.Sign(p, sk, msg, 2, base)
	if err != nil {
		log.Fatal(err)
	}

	env := envelope{
		Primitive:   "xmss",
		Description: "Balanced and unbalanced XMSS KATs. The unbalanced auth-path length map pins §B.3 left-filled tree geometry. Roundtrip snapshots pin the byte-exact (root, sig) produced for fixed seeds, so cross-language ports diff against the Go reference.",
		NBytes:      p.N,
		Cases: []any{
			map[string]any{
				"name":       "uxmss_authpath_len_n6",
				"kind":       "uxmss_authpath_length",
				"num_leaves": 6,
				"expected": map[string]int{
					"0": 1, "1": 2, "2": 3, "3": 4, "4": 5, "5": 5,
				},
			},
			map[string]any{
				"name":               "xmss_balanced_h4_wotstw_idx5",
				"kind":               "balanced_roundtrip",
				"height":             4,
				"wots": map[string]int{
					"n": 16, "m": 16, "w": 16,
				},
				"pk_seed_hex":        hex.EncodeToString(p.PKSeed),
				"base_adrs":          adrsSpec(base),
				"sk_seed_hex":        hex.EncodeToString(sk),
				"msg_hex":            hex.EncodeToString(msg),
				"idx":                idx,
				"expected_root_hex":  hex.EncodeToString(root),
				"expected_sig_hex":   hex.EncodeToString(sig),
			},
			map[string]any{
				"name":   "uxmss_n5_wotsplusc_q2",
				"kind":   "uxmss_roundtrip",
				"num_leaves": 5,
				"wotsplusc": map[string]int{
					"n": 16, "m": 16, "w": 16, "z": 0, "s": 240, "r_bits": 32,
				},
				"pk_seed_hex":       hex.EncodeToString(p.PKSeed),
				"base_adrs":         adrsSpec(base),
				"sk_seed_hex":       hex.EncodeToString(sk),
				"msg_hex":           hex.EncodeToString(msg),
				"q":                 2,
				"expected_root_hex": hex.EncodeToString(uRoot),
				"expected_sig_hex":  hex.EncodeToString(uSig),
			},
		},
	}
	writeFile("xmss.json", env)
}

// --- pors.json -----------------------------------------------------

func genPors() {
	p := l1Params()
	pp := pors.PORSParams{N: 16, K: 2, ALog2: 3, RBits: 16, MMax: 8}
	var base hash.ADRS
	base.SetLayer(0)
	base.SetTree(0xABCD)
	base.SetKeyPair(7)
	sk := repeat(0x42, 16)
	msg := repeat(0x5C, 32)
	root, err := pp.GenPK(p, sk, base)
	if err != nil {
		log.Fatal(err)
	}
	sig, err := pp.Sign(p, sk, msg, base)
	if err != nil {
		log.Fatal(err)
	}

	env := envelope{
		Primitive:   "pors",
		Description: "PORS+FP KATs. HashToSubset cases pin the digest → (tau, distinct indices, ok) extraction used inside the grinding loop. Tree-shape cases pin the left-filled Merkle layout for balanced and non-power-of-2 parameter sets. Roundtrip snapshot pins byte-exact (root, sig) for a fixed seed.",
		NBytes:      p.N,
		Cases: []any{
			map[string]any{
				"name":             "hashtosubset_w16_extracts_tau",
				"kind":             "hashtosubset",
				"digest_hex":       "b212340000",
				"tau_offset_bits":  8,
				"k":                3,
				"a":                4,
				"t":                16,
				"expected_ok":      true,
				"expected_tau":     "b2",
				"expected_indices": []int{1, 2, 3},
			},
			map[string]any{
				"name":            "hashtosubset_insufficient_distinct",
				"kind":            "hashtosubset",
				"digest_hex":      "1111110000",
				"tau_offset_bits": 0,
				"k":               3,
				"a":               4,
				"t":               16,
				"expected_ok":     false,
			},
			map[string]any{
				"name":            "hashtosubset_rejects_out_of_range",
				"kind":            "hashtosubset",
				"digest_hex":      "abcde000",
				"tau_offset_bits": 0,
				"k":               3,
				"a":               4,
				"t":               11,
				"expected_ok":     false,
			},
			map[string]any{
				"name":             "hashtosubset_wide_range_accepts",
				"kind":             "hashtosubset",
				"digest_hex":       "abcde000",
				"tau_offset_bits":  0,
				"k":                3,
				"a":                4,
				"t":                16,
				"expected_ok":      true,
				"expected_indices": []int{10, 11, 12},
			},
			map[string]any{
				"name":                  "treeshape_balanced_k8_a4",
				"kind":                  "treeshape",
				"n":                     16,
				"k":                     8,
				"a":                     4,
				"r_bits":                16,
				"m_max":                 32,
				"expected_total_leaves": 128,
				"expected_tree_height":  7,
				"expected_balanced":     true,
				"leaf_coords_all":       true,
			},
			map[string]any{
				"name":                  "treeshape_unbalanced_k3_a2",
				"kind":                  "treeshape",
				"n":                     16,
				"k":                     3,
				"a":                     2,
				"r_bits":                20,
				"m_max":                 10,
				"expected_total_leaves": 12,
				"expected_tree_height":  4,
				"expected_balanced":     false,
				"bottom_leaves": map[string]any{
					"range": []int{0, 8}, "level": 4, "pos_offset": 0,
				},
				"upper_leaves": map[string]any{
					"range": []int{8, 12}, "level": 3, "pos_offset": -4,
				},
			},
			map[string]any{
				"name": "pors_k2_a3_m32_roundtrip",
				"kind": "pors_roundtrip",
				"params": map[string]int{
					"n": 16, "k": 2, "a": 3, "r_bits": 16, "m_max": 8,
				},
				"pk_seed_hex":       hex.EncodeToString(p.PKSeed),
				"base_adrs":         adrsSpec(base),
				"sk_seed_hex":       hex.EncodeToString(sk),
				"msg_hex":           hex.EncodeToString(msg),
				"expected_root_hex": hex.EncodeToString(root),
				"expected_sig_hex":  hex.EncodeToString(sig),
			},
		},
	}
	writeFile("pors.json", env)
}

// --- octopus.json --------------------------------------------------

func genOctopus() {
	// All octopus cases are deterministic tree-arithmetic KATs; nothing to
	// compute at generator time. The data below mirrors what the Go tests
	// verify: paper §C Fig 21, the empty / single-leaf cases, and the
	// mixed-depth examples.
	mkLeaf := func(lvl, idx uint32) map[string]uint32 {
		return map[string]uint32{"level": lvl, "index": idx}
	}
	env := envelope{
		Primitive:   "octopus",
		Description: "Octopus algorithm (§C Fig 21) KATs. Given a set of revealed leaves in a height-h Merkle tree, the auth set contains the minimal set of sibling nodes needed to recompute the root. Vectors pin the canonical output order across ports.",
		NBytes:      0,
		Cases: []any{
			map[string]any{
				"name":   "paper_fig21_height3_leaves_0_3_6",
				"kind":   "balanced",
				"h":      3,
				"leaves": []uint32{0, 3, 6},
				"expected_auth": []any{
					mkLeaf(3, 1), mkLeaf(3, 2), mkLeaf(3, 7), mkLeaf(2, 2),
				},
			},
			map[string]any{
				"name":          "full_leaf_set_height3_empty",
				"kind":          "balanced",
				"h":             3,
				"leaves":        []uint32{0, 1, 2, 3, 4, 5, 6, 7},
				"expected_auth": []any{},
			},
			map[string]any{
				"name":                 "single_leaf_height4_length",
				"kind":                 "balanced_length_only",
				"h":                    4,
				"leaves":               []uint32{5},
				"expected_auth_length": 4,
			},
			map[string]any{
				"name": "mixed_depth_full_leaves_h2_empty",
				"kind": "mixed",
				"h":    2,
				"leaves": []any{
					mkLeaf(2, 0), mkLeaf(2, 1), mkLeaf(1, 1),
				},
				"expected_auth": []any{},
			},
			map[string]any{
				"name": "mixed_depth_single_leaf",
				"kind": "mixed",
				"h":    2,
				"leaves": []any{
					mkLeaf(2, 0),
				},
				"expected_auth": []any{
					mkLeaf(2, 1), mkLeaf(1, 1),
				},
			},
		},
	}
	// Sanity: regenerator must recompute the balanced case and trip if
	// the algorithm drifts. This also exercises the imported `octopus`
	// package so `go vet` does not flag the import as unused.
	if got := octopus.Octopus([]uint32{0, 3, 6}, 3); len(got) != 4 {
		log.Fatalf("genvectors: octopus self-check failed: %+v", got)
	}
	writeFile("octopus.json", env)
}

// --- sphincs.json --------------------------------------------------

func genSphincs() {
	// Paper parameter oracle (source: BlockstreamResearch
	// SPHINCS-Parameters costs.sage + dump_katfixtures.sage).
	paperCompact := map[string]any{
		"name":                 "shrimps_compact",
		"kind":                 "paper_parameter_set",
		"scheme":               "W+C_P+FP",
		"q_s_log2":             10,
		"h":                    12,
		"d":                    1,
		"a":                    17,
		"k":                    8,
		"w":                    16,
		"swn":                  240,
		"l":                    32,
		"t":                    1048576,
		"m_max":                105,
		"sig_size_bytes":       2548,
		"security_bits":        128.0,
		"sign_compressions":    6797002,
		"verify_compressions":  494,
	}
	paperFallback := map[string]any{
		"name":                 "shrimps_fallback",
		"kind":                 "paper_parameter_set",
		"scheme":               "W+C_P+FP",
		"q_s_log2":             40,
		"h":                    40,
		"d":                    5,
		"a":                    14,
		"k":                    11,
		"w":                    256,
		"swn":                  2040,
		"l":                    16,
		"t":                    180224,
		"m_max":                118,
		"sig_size_bytes":       4036,
		"security_bits":        128.0,
		"sign_compressions":    6419013,
		"verify_compressions":  10559,
	}
	// Paper Table 1 bold W+C P+FP row at q_s=2^30. `m_max` = 106 is
	// back-computed from the 3440 B sig oracle:
	//   3440 = 2n + (k·n + m_max·n) + d·(wots+c sig + h/d·n)
	//        = 32 + (160 + 16·m_max) + 4·(260 + 128)
	//        = 1744 + 16·m_max
	// Table does not publish m_max explicitly; the oracle fixes
	// sig_size_bytes and TestKATPaperSigSizes asserts SigSize()
	// byte-exact, which pins m_max implicitly.
	paperFallbackQs30 := map[string]any{
		"name":                 "alt_fallback_qs30",
		"kind":                 "paper_parameter_set",
		"scheme":               "W+C_P+FP",
		"q_s_log2":             30,
		"h":                    32,
		"d":                    4,
		"a":                    14,
		"k":                    10,
		"w":                    256,
		"swn":                  2040,
		"l":                    16,
		"t":                    163840,
		"m_max":                106,
		"sig_size_bytes":       3440,
		"security_bits":        128.0,
		"sign_compressions":    5250000,
		"verify_compressions":  8472,
	}
	// Paper Table 2 W+C P+FP rows at q_s=2^20. Two w values bracket the
	// signature-size/verify-cost tradeoff the paper lays out: w=16
	// keeps the verify budget small (~752 compressions) at ~3128 B;
	// w=256 halves chain count and tightens to ~2856 B at the cost of
	// a ~5× heavier verify (~4372 compressions). `m_max` back-computed
	// from each SigSize oracle the same way as the q_s=2^30 row above.
	paperQs20W16 := map[string]any{
		"name":                 "alt_qs20_w16",
		"kind":                 "paper_parameter_set",
		"scheme":               "W+C_P+FP",
		"q_s_log2":             20,
		"h":                    24,
		"d":                    2,
		"a":                    16,
		"k":                    8,
		"w":                    16,
		"swn":                  240,
		"l":                    32,
		"t":                    524288,
		"m_max":                97,
		"sig_size_bytes":       3128,
		"security_bits":        128.0,
		"sign_compressions":    6870000,
		"verify_compressions":  752,
	}
	paperQs20W256 := map[string]any{
		"name":                 "alt_qs20_w256",
		"kind":                 "paper_parameter_set",
		"scheme":               "W+C_P+FP",
		"q_s_log2":             20,
		"h":                    20,
		"d":                    2,
		"a":                    15,
		"k":                    10,
		"w":                    256,
		"swn":                  2040,
		"l":                    16,
		"t":                    327680,
		"m_max":                114,
		"sig_size_bytes":       2856,
		"security_bits":        128.0,
		"sign_compressions":    10780000,
		"verify_compressions":  4372,
	}

	// SHRIMPS compact variants from Delving thread 2355 spanning
	// q_s ∈ {2^5, 2^10, 2^12, 2^14}. Jonas Nick published a table of
	// `(k, a, h, d)` tuples with `size + 16 B` overhead (the SHRIMPS
	// sibling-pk tail); the oracle here strips the 16-byte overhead
	// and back-computes `m_max` from the bare SigSize the same way as
	// the paper Table 1/2 rows above. All rows share w=16, ℓ=32,
	// S_{w,n}=240, m=16, rBits=32 → WOTS+C sig = 516 B.
	//
	// The q_s=2^10, (k=8, a=17) row is already covered by `shrimps_compact`
	// above — the 7 rows here are the alternatives. Sign cost is the
	// thread-reported figure in approximate compressions; verify cost is
	// not published in the thread and is left at 0.
	mkCompact := func(name string, qsLog2, k, a, h, d, mmax, sigBytes, signCost int) map[string]any {
		return map[string]any{
			"name":                 name,
			"kind":                 "paper_parameter_set",
			"scheme":               "W+C_P+FP",
			"q_s_log2":             qsLog2,
			"h":                    h,
			"d":                    d,
			"a":                    a,
			"k":                    k,
			"w":                    16,
			"swn":                  240,
			"l":                    32,
			"t":                    k << uint(a),
			"m_max":                mmax,
			"sig_size_bytes":       sigBytes,
			"security_bits":        128.0,
			"sign_compressions":    signCost,
			"verify_compressions":  0, // thread does not publish verify cost
		}
	}
	delvingCompactVariants := []map[string]any{
		mkCompact("alt_compact_qs5_k10_a12_h12_d1", 5, 10, 12, 12, 1, 88, 2308, 2500000),
		mkCompact("alt_compact_qs10_k12_a12_h12_d1", 10, 12, 12, 12, 1, 110, 2692, 2400000),
		mkCompact("alt_compact_qs12_k10_a14_h14_d1", 12, 10, 14, 14, 1, 105, 2612, 9900000),
		mkCompact("alt_compact_qs12_k12_a13_h12_d1", 12, 12, 13, 12, 1, 121, 2868, 2700000),
		mkCompact("alt_compact_qs14_k8_a17_h16_d1", 14, 8, 17, 16, 1, 102, 2564, 41000000),
		mkCompact("alt_compact_qs14_k10_a15_h14_d1", 14, 10, 15, 14, 1, 114, 2756, 10900000),
		mkCompact("alt_compact_qs14_k10_a12_h22_d2", 14, 10, 12, 22, 2, 88, 2984, 2500000),
	}

	// Delving thread 2355 follow-up exploration: compact at w=256 instead of
	// the shipped w=16 to trade verify cost for sig size. Same
	// (h=12, d=1, k=8, a=17) as `shrimps_compact` above; ℓ drops from
	// 32 to 16 chains at w=256 and the natural Sw,n midpoint becomes
	// 2040. Reuses MMax=105 because Octopus fit depends only on the
	// PORS+FP (k, a) geometry. SigSize = 2292 B (vs 2548 B at w=16).
	// Not published with thread-side sign/verify cost figures so the
	// compressions fields stay zero.
	altCompactW256 := map[string]any{
		"name":                "alt_compact_qs10_w256_k8_a17",
		"kind":                "paper_parameter_set",
		"scheme":              "W+C_P+FP",
		"q_s_log2":            10,
		"h":                   12,
		"d":                   1,
		"a":                   17,
		"k":                   8,
		"w":                   256,
		"swn":                 2040,
		"l":                   16,
		"t":                   1048576,
		"m_max":               105,
		"sig_size_bytes":      2292,
		"security_bits":       128.0,
		"sign_compressions":   0,
		"verify_compressions": 0,
	}

	// Roundtrip snapshot: tiny demo params so the snapshot is cheap.
	p := l1Params()
	wpc, err := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		log.Fatal(err)
	}
	porsP := pors.PORSParams{N: 16, K: 3, ALog2: 3, RBits: 20, MMax: 12}
	sp := sphincs.SPHINCSParams{N: 16, H: 4, D: 2, WOTS: wpc, PORS: porsP, RBits: 32}
	if err := sp.Validate(); err != nil {
		log.Fatalf("sphincs validate: %v", err)
	}
	demoRoundtrip := sphincsRoundtripCase(p, sp,
		"sphincs_demo_h4_d2_k3_a3_roundtrip",
		repeat(0x11, 16), repeat(0x22, 16), repeat(0, 16),
		[]byte("hashsig-sphincs-roundtrip-kat"),
		map[string]int{"n": 16, "m": 16, "w": 16, "z": 0, "s": 240, "r_bits": 32},
		map[string]int{"n": 16, "k": 3, "a": 3, "r_bits": 20, "m_max": 12},
	)

	// Canonical paper-param roundtrips (A3). Keygen at fallback params
	// (h=40, d=5, w=256) takes seconds — this is the only KAT in the
	// repo pinning byte-exact SPHINCS+ wire at shipped production
	// parameters, so the cost is worth paying every `make check`.
	compactRoundtrip := sphincsPaperCompactRoundtripCase(p)
	fallbackRoundtrip := sphincsPaperFallbackRoundtripCase(p)

	cases := []any{paperCompact, paperFallback, paperFallbackQs30, paperQs20W16, paperQs20W256, altCompactW256}
	for _, v := range delvingCompactVariants {
		cases = append(cases, v)
	}
	cases = append(cases, demoRoundtrip, compactRoundtrip, fallbackRoundtrip)

	env := envelope{
		Primitive:   "sphincs",
		Description: "SPHINCS+ (W+C P+FP) paper parameter oracle plus a deterministic roundtrip snapshot at demo-scale parameters. The paper oracle pins signature-size arithmetic against costs.sage; the roundtrip pins byte-exact (pk_root, sig) for fixed seeds.",
		NBytes:      p.N,
		Cases:       cases,
	}
	writeFile("sphincs.json", env)
}

// --- hd.json -------------------------------------------------------

func genHd() {
	// Deterministic 32-byte root-seed stand-in. Real wallets feed a
	// BIP39-derived 64-byte seed; the fixture picks a fixed 32-byte
	// value so the KAT output is stable.
	rootSeed := repeat(0x5E, 32)
	masterSeed, masterCC, err := hd.DeriveMaster(rootSeed)
	if err != nil {
		log.Fatalf("hd DeriveMaster: %v", err)
	}
	child0Seed, child0CC, err := hd.DeriveChild(masterSeed, masterCC, 0)
	if err != nil {
		log.Fatalf("hd DeriveChild 0: %v", err)
	}
	child42Seed, child42CC, err := hd.DeriveChild(masterSeed, masterCC, 42)
	if err != nil {
		log.Fatalf("hd DeriveChild 42: %v", err)
	}
	childMaxSeed, childMaxCC, err := hd.DeriveChild(masterSeed, masterCC, ^uint32(0))
	if err != nil {
		log.Fatalf("hd DeriveChild max: %v", err)
	}
	path := []uint32{1, 2, 3}
	pathSeed, pathCC, err := hd.DerivePath(masterSeed, masterCC, path)
	if err != nil {
		log.Fatalf("hd DerivePath: %v", err)
	}

	env := envelope{
		Primitive:   "hd",
		Description: "Hardened-only hierarchical key derivation (paper §14 Fig 15). HMAC-SHA512(chainCode, parentSeed || uint32BE(index)) → 32-byte child seed ‖ 32-byte child chain code. Master bootstrap binds a hashsig-specific label so HD output cannot collide with BIP32's under the same root seed.",
		NBytes:      hd.SeedLen,
		Cases: []any{
			map[string]any{
				"name":               "master_from_rootseed_0x5e_32B",
				"kind":               "derive_master",
				"root_seed_hex":      hex.EncodeToString(rootSeed),
				"expected_seed_hex":  hex.EncodeToString(masterSeed),
				"expected_chain_hex": hex.EncodeToString(masterCC),
			},
			map[string]any{
				"name":               "child_idx0_from_master",
				"kind":               "derive_child",
				"parent_seed_hex":    hex.EncodeToString(masterSeed),
				"parent_chain_hex":   hex.EncodeToString(masterCC),
				"index":              0,
				"expected_seed_hex":  hex.EncodeToString(child0Seed),
				"expected_chain_hex": hex.EncodeToString(child0CC),
			},
			map[string]any{
				"name":               "child_idx42_from_master",
				"kind":               "derive_child",
				"parent_seed_hex":    hex.EncodeToString(masterSeed),
				"parent_chain_hex":   hex.EncodeToString(masterCC),
				"index":              42,
				"expected_seed_hex":  hex.EncodeToString(child42Seed),
				"expected_chain_hex": hex.EncodeToString(child42CC),
			},
			map[string]any{
				"name":               "child_idx_maxU32_from_master",
				"kind":               "derive_child",
				"parent_seed_hex":    hex.EncodeToString(masterSeed),
				"parent_chain_hex":   hex.EncodeToString(masterCC),
				"index":              uint64(^uint32(0)),
				"expected_seed_hex":  hex.EncodeToString(childMaxSeed),
				"expected_chain_hex": hex.EncodeToString(childMaxCC),
			},
			map[string]any{
				"name":               "path_1_2_3_from_master",
				"kind":               "derive_path",
				"parent_seed_hex":    hex.EncodeToString(masterSeed),
				"parent_chain_hex":   hex.EncodeToString(masterCC),
				"path":               path,
				"expected_seed_hex":  hex.EncodeToString(pathSeed),
				"expected_chain_hex": hex.EncodeToString(pathCC),
			},
		},
	}
	writeFile("hd.json", env)
}

// sphincsRoundtripCase builds a `sphincs_roundtrip` KAT entry. Shared
// between the demo-param snapshot and the canonical paper-param
// snapshots so the JSON shape stays uniform.
func sphincsRoundtripCase(
	p *hash.Params, sp sphincs.SPHINCSParams,
	name string, skSeed, skPRF, opt, msg []byte,
	wotsFields, porsFields map[string]int,
) map[string]any {
	pkRoot, err := sp.GenPK(p, skSeed)
	if err != nil {
		log.Fatalf("sphincs genpk %q: %v", name, err)
	}
	sig, err := sp.Sign(p, skSeed, skPRF, opt, msg, pkRoot)
	if err != nil {
		log.Fatalf("sphincs sign %q: %v", name, err)
	}
	return map[string]any{
		"name": name,
		"kind": "sphincs_roundtrip",
		"params": map[string]any{
			"n":         sp.N,
			"h":         sp.H,
			"d":         sp.D,
			"r_bits":    sp.RBits,
			"wotsplusc": wotsFields,
			"pors":      porsFields,
		},
		"pk_seed_hex":          hex.EncodeToString(p.PKSeed),
		"sk_seed_hex":          hex.EncodeToString(skSeed),
		"sk_prf_hex":           hex.EncodeToString(skPRF),
		"opt_hex":              hex.EncodeToString(opt),
		"msg_hex":              hex.EncodeToString(msg),
		"expected_pk_root_hex": hex.EncodeToString(pkRoot),
		"expected_sig_hex":     hex.EncodeToString(sig),
	}
}

// sphincsPaperCompactRoundtripCase builds a SPHINCS+ roundtrip KAT at
// the SHRIMPS compact Delving-thread-2355 parameter set (q_s=2^10,
// h=12, d=1, k=8, a=17, w=16). Keygen cost is modest (one XMSS layer
// of height 12) so this finishes in under a second on commodity CPUs.
func sphincsPaperCompactRoundtripCase(p *hash.Params) map[string]any {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 16, 0, 240, 32)
	if err != nil {
		log.Fatalf("paper compact wotsc: %v", err)
	}
	sp := sphincs.SPHINCSParams{
		N: 16, H: 12, D: 1,
		WOTS:  wp,
		PORS:  pors.PORSParams{N: 16, K: 8, ALog2: 17, RBits: 32, MMax: 105},
		RBits: 32,
	}
	return sphincsRoundtripCase(p, sp,
		"sphincs_compact_paper_roundtrip",
		repeat(0xC1, 16), repeat(0xC2, 16), repeat(0, 16),
		[]byte("hashsig-sphincs-compact-paper-roundtrip"),
		map[string]int{"n": 16, "m": 16, "w": 16, "z": 0, "s": 240, "r_bits": 32},
		map[string]int{"n": 16, "k": 8, "a": 17, "r_bits": 32, "m_max": 105},
	)
}

// sphincsPaperFallbackRoundtripCase builds a SPHINCS+ roundtrip KAT at
// the paper Table 1 bold W+C P+FP parameter set (q_s=2^40, h=40, d=5,
// k=11, a=14, w=256). Keygen cost dominates the `make vectors` and
// `make check` wall-clock — ~5-10 s on commodity CPUs — but this is
// the only KAT pinning byte-exact SPHINCS+ wire at production params.
func sphincsPaperFallbackRoundtripCase(p *hash.Params) map[string]any {
	wp, err := wotsc.NewWOTSPlusCParams(16, 16, 256, 0, 2040, 32)
	if err != nil {
		log.Fatalf("paper fallback wotsc: %v", err)
	}
	sp := sphincs.SPHINCSParams{
		N: 16, H: 40, D: 5,
		WOTS:  wp,
		PORS:  pors.PORSParams{N: 16, K: 11, ALog2: 14, RBits: 32, MMax: 118},
		RBits: 32,
	}
	return sphincsRoundtripCase(p, sp,
		"sphincs_fallback_paper_roundtrip",
		repeat(0xF1, 16), repeat(0xF2, 16), repeat(0, 16),
		[]byte("hashsig-sphincs-fallback-paper-roundtrip"),
		map[string]int{"n": 16, "m": 16, "w": 256, "z": 0, "s": 2040, "r_bits": 32},
		map[string]int{"n": 16, "k": 11, "a": 14, "r_bits": 32, "m_max": 118},
	)
}

// --- shrincs.json --------------------------------------------------

func genShrincs() {
	ctx := context.Background()
	seed := [32]byte{}
	for i := range seed {
		seed[i] = 0x42
	}

	// One paper-param keygen amortized across every roundtrip and
	// pk case. Nil StateIO keeps Counter in-memory so genvectors can
	// override it per case without reloading from disk.
	k, err := shrincs.NewStatefulKey(ctx, seed, nil)
	if err != nil {
		log.Fatalf("shrincs keygen: %v", err)
	}

	var cases []any

	// shrincs_pk: fixed seed → deterministic 32-byte SHRINCS pubkey.
	// The upper 16 bytes are H(pk_stateful || pk_stateless)[:16] —
	// ports that want to diff the composition in isolation re-derive
	// pk_stateful and pk_stateless from seed and hash them here.
	cases = append(cases, map[string]any{
		"name":            "shrincs_pk",
		"kind":            "shrincs_pk",
		"seed_hex":        hex.EncodeToString(seed[:]),
		"expected_pk_hex": hex.EncodeToString(k.PublicKey),
	})

	// Stateful roundtrips at q ∈ {0, 1, 232}. q = 232 is the largest
	// leaf index for which statefulBodyLen(q) < statelessBodyLen()
	// under the min-rule (see `spec/pseudocode/shrincs.md`), so it is
	// the rightmost stateful-path case.
	for _, q := range []uint64{0, 1, 232} {
		k.Counter = q
		msg := fmt.Appendf(nil, "hashsig-shrincs-stateful-q=%d", q)
		sig, err := k.Sign(ctx, msg)
		if err != nil {
			log.Fatalf("shrincs sign q=%d: %v", q, err)
		}
		if !sig.IsStateful() {
			log.Fatalf("expected stateful sig at q=%d, got fallback", q)
		}
		cases = append(cases, map[string]any{
			"name":              fmt.Sprintf("shrincs_stateful_roundtrip_q%d", q),
			"kind":              "shrincs_stateful_roundtrip",
			"seed_hex":          hex.EncodeToString(seed[:]),
			"counter":           q,
			"msg_hex":           hex.EncodeToString(msg),
			"expected_body_hex": hex.EncodeToString(sig.Body),
		})
	}

	// Stateless roundtrip: setting Counter = NumLeaves forces the
	// min-rule fallback branch regardless of the statefulBodyLen
	// computation.
	k.Counter = shrincs.NumLeaves
	msgSl := []byte("hashsig-shrincs-stateless-roundtrip")
	sigSl, err := k.Sign(ctx, msgSl)
	if err != nil {
		log.Fatalf("shrincs sign stateless: %v", err)
	}
	if sigSl.IsStateful() {
		log.Fatalf("expected stateless sig, got stateful")
	}
	cases = append(cases, map[string]any{
		"name":              "shrincs_stateless_roundtrip",
		"kind":              "shrincs_stateless_roundtrip",
		"seed_hex":          hex.EncodeToString(seed[:]),
		"msg_hex":           hex.EncodeToString(msgSl),
		"expected_body_hex": hex.EncodeToString(sigSl.Body),
	})

	// State-file body layout. Inputs are hand-chosen root stand-ins
	// so ports can test the byte layout without first running keygen.
	// State-file body shape (post-B10): [8 B counter BE][16 B stf_root][16 B stl_root].
	stfStandin := repeat(0x11, 16)
	stlStandin := repeat(0x22, 16)
	for _, ctr := range []uint64{0, 1, uint64(shrincs.NumLeaves) - 1} {
		body := make([]byte, 40)
		binary.BigEndian.PutUint64(body[:8], ctr)
		copy(body[8:24], stfStandin)
		copy(body[24:40], stlStandin)
		cases = append(cases, map[string]any{
			"name":              fmt.Sprintf("shrincs_state_file_body_ctr%d", ctr),
			"kind":              "shrincs_state_file_body",
			"counter":           ctr,
			"stf_root_hex":      hex.EncodeToString(stfStandin),
			"stl_root_hex":      hex.EncodeToString(stlStandin),
			"expected_body_hex": hex.EncodeToString(body),
		})
	}

	// CRC trailer on the canonical wire form: state.AppendCRC(body)
	// returns body || crc32_ieee(body)_big_endian. Pin a concrete
	// body so ports can diff just the trailer computation.
	crcProbe := []byte("hashsig-crc-probe-body")
	crcBundle := state.AppendCRC(crcProbe)
	cases = append(cases, map[string]any{
		"name":                 "shrincs_crc_trailer",
		"kind":                 "crc_trailer",
		"body_hex":             hex.EncodeToString(crcProbe),
		"expected_trailer_hex": hex.EncodeToString(crcBundle[len(crcProbe):]),
	})

	// Min-rule dispatch boundary: pin the exact q at which the signer
	// crosses from stateful to stateless. Encoded as (q, stateful_body_bytes,
	// stateless_body_bytes, is_stateful) so a port can cross-check each
	// side of the boundary.
	statelessLen := k.StatelessBodyLen()
	for _, q := range []uint64{0, 231, 232, 233} {
		stfLen := k.StatefulBodyLen(q)
		cases = append(cases, map[string]any{
			"name":                     fmt.Sprintf("shrincs_dispatch_boundary_q%d", q),
			"kind":                     "shrincs_dispatch_boundary",
			"q":                        q,
			"stateful_body_len":        stfLen,
			"stateless_body_len":       statelessLen,
			"expected_stateful_chosen": stfLen < statelessLen,
		})
	}

	env := envelope{
		Primitive: "shrincs",
		Description: "SHRINCS single-device wrapper (paper §B.3). Pins the 32-byte composite pubkey, " +
			"byte-exact Body for stateful roundtrips at q ∈ {0, 1, 232} (largest stateful q under the " +
			"min-rule at shipped params), byte-exact Body for the stateless fallback, the 40-byte " +
			"state-file body layout, the CRC32 trailer, and the min-rule stateful↔stateless dispatch boundary at q=232.",
		NBytes: 16,
		Cases:  cases,
	}
	writeFile("shrincs.json", env)
}

// --- shrimps.json --------------------------------------------------

func genShrimps() {
	ctx := context.Background()
	seed := [32]byte{}
	for i := range seed {
		seed[i] = 0x7E
	}
	// Small budgets keep the force-fallback case reachable without
	// many dummy signs: NDev=2, NDsig=2 → compact budget 4, fallback
	// budget 2. Override the counters directly before each Sign.
	const nDev, nDsig uint32 = 2, 2

	k, err := shrimps.NewKey(ctx, seed, "genvectors", nil, nDev, nDsig)
	if err != nil {
		log.Fatalf("shrimps keygen: %v", err)
	}
	defer func() { _ = k.Close() }()

	var cases []any

	cases = append(cases, map[string]any{
		"name":            "shrimps_pk",
		"kind":            "shrimps_pk",
		"seed_hex":        hex.EncodeToString(seed[:]),
		"n_dev":           nDev,
		"n_dsig":          nDsig,
		"expected_pk_hex": hex.EncodeToString(k.PublicKey[:]),
	})

	// Compact roundtrip: DeviceCounter < NDev·NDsig → compact path.
	k.DeviceCounter = 0
	k.FallbackCtr = 0
	msgC := []byte("hashsig-shrimps-compact-roundtrip")
	sigC, err := k.Sign(ctx, msgC)
	if err != nil {
		log.Fatalf("shrimps compact sign: %v", err)
	}
	if sigC.UsesFallback {
		log.Fatalf("expected compact sig, got fallback")
	}
	cases = append(cases, map[string]any{
		"name":              "shrimps_compact_roundtrip",
		"kind":              "shrimps_compact_roundtrip",
		"seed_hex":          hex.EncodeToString(seed[:]),
		"n_dev":             nDev,
		"n_dsig":            nDsig,
		"device_counter":    uint64(0),
		"msg_hex":           hex.EncodeToString(msgC),
		"expected_body_hex": hex.EncodeToString(sigC.Body),
	})

	// Fallback roundtrip: bump DeviceCounter past the compact budget so
	// Sign falls through to the fallback instance.
	k.DeviceCounter = uint64(nDev) * uint64(nDsig)
	k.FallbackCtr = 0
	msgF := []byte("hashsig-shrimps-fallback-roundtrip")
	sigF, err := k.Sign(ctx, msgF)
	if err != nil {
		log.Fatalf("shrimps fallback sign: %v", err)
	}
	if !sigF.UsesFallback {
		log.Fatalf("expected fallback sig, got compact")
	}
	cases = append(cases, map[string]any{
		"name":              "shrimps_fallback_roundtrip",
		"kind":              "shrimps_fallback_roundtrip",
		"seed_hex":          hex.EncodeToString(seed[:]),
		"n_dev":             nDev,
		"n_dsig":            nDsig,
		"device_counter":    uint64(nDev) * uint64(nDsig),
		"fallback_counter":  uint64(0),
		"msg_hex":           hex.EncodeToString(msgF),
		"expected_body_hex": hex.EncodeToString(sigF.Body),
	})

	// State-file body layout (post-B10): 32 B =
	// [8 B device_counter][8 B fallback_counter][16 B combined_root].
	// Inputs are hand-chosen so the KAT tests layout in isolation.
	combinedStandin := repeat(0x33, 16)
	type stateFileProbe struct{ devCtr, fbCtr uint64 }
	for _, p := range []stateFileProbe{
		{0, 0},
		{1, 0},
		{^uint64(0), ^uint64(0)},
	} {
		body := make([]byte, 32)
		binary.BigEndian.PutUint64(body[:8], p.devCtr)
		binary.BigEndian.PutUint64(body[8:16], p.fbCtr)
		copy(body[16:32], combinedStandin)
		cases = append(cases, map[string]any{
			"name":              fmt.Sprintf("shrimps_state_file_body_dev%d_fb%d", p.devCtr, p.fbCtr),
			"kind":              "shrimps_state_file_body",
			"device_counter":    p.devCtr,
			"fallback_counter":  p.fbCtr,
			"combined_root_hex": hex.EncodeToString(combinedStandin),
			"expected_body_hex": hex.EncodeToString(body),
		})
	}

	// Length-dispatch case (replaces the stale tag_dispatch that the
	// pre-B6 wire carried). Pin that the compact and fallback body
	// lengths are disjoint at shipped params so len(body) alone
	// selects the verify path.
	cases = append(cases, map[string]any{
		"name":                   "shrimps_length_dispatch",
		"kind":                   "shrimps_length_dispatch",
		"expected_compact_len":   len(sigC.Body),
		"expected_fallback_len":  len(sigF.Body),
		"expected_disjoint":      len(sigC.Body) != len(sigF.Body),
		"expected_overhead_each": 16,
	})

	env := envelope{
		Primitive: "shrimps",
		Description: "SHRIMPS multi-device wrapper. Pins the 32-byte SHRIMPS pubkey, byte-exact " +
			"Body for compact and fallback roundtrips, the 32-byte state-file body layout, and " +
			"the compact↔fallback length-dispatch disjointness at shipped params. All signatures " +
			"use the thread-2355-literal [SPHINCS+ sig][16 B pk_sibling] layout (16 B overhead); " +
			"no tag byte, no wire counter.",
		NBytes: 16,
		Cases:  cases,
	}
	writeFile("shrimps.json", env)
}

func main() {
	genHash()
	genWotsc()
	genXmss()
	genPors()
	genOctopus()
	genSphincs()
	genHd()
	genShrincs()
	genShrimps()
	fmt.Println("done")
}
