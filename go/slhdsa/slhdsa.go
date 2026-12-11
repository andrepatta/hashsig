package slhdsa

import (
	"encoding/binary"
	"errors"

	"github.com/andrepatta/hashsig/go/fors"
	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/xmss"
)

const (
	layers     = hash.SphxLayerCount
	xmssHeight = hash.SphxXmssHeight

	// SignatureSize is SPHX_SIGNATURE_SIZE: R || FORS signature || hypertree signature.
	SignatureSize = hash.SphxSignatureSize
	// HypertreeSignatureSize is HYPERTREE_SIGNATURE_SIZE.
	HypertreeSignatureSize = hash.HypertreeSignatureSize
	// MaxContextLen is the longest context SLH-DSA accepts.
	MaxContextLen = 255
)

// ErrContextTooLong reports a context longer than 255 bytes.
var ErrContextTooLong = errors.New("slhdsa: context longer than 255 bytes")

// Root computes sl_root, the root of the top-layer XMSS tree.
func Root(c *hash.Ctx, skSeed []byte) hash.Node {
	return xmss.Node(c, skSeed, 0, xmssHeight, layers-1, 0)
}

// DigestMessage is slh_dsa_digest_message: the FORS digest, the
// bottom-layer XMSS tree index and the FORS keypair index derived from
// H_msg_sl.
func DigestMessage(r, pkSeed, slRoot, msg []byte) (forsDigest []byte, treeIndex uint64, leafIndex uint32) {
	d := hash.HMsgSl(r, pkSeed, slRoot, msg)
	forsDigest = append([]byte(nil), d[:hash.ForsDigestSize]...)
	var tb [8]byte
	copy(tb[8-hash.SphxDigestTreeIndexSize:], d[hash.ForsDigestSize:hash.ForsDigestSize+hash.SphxDigestTreeIndexSize])
	treeIndex = binary.BigEndian.Uint64(tb[:]) & (1<<hash.SphxTreeIndexBits - 1)
	var lb [4]byte
	copy(lb[4-hash.SphxDigestLeafIndexSize:], d[hash.ForsDigestSize+hash.SphxDigestTreeIndexSize:hash.SphxDigestPrefixSize])
	leafIndex = binary.BigEndian.Uint32(lb[:]) & (1<<xmssHeight - 1)
	return forsDigest, treeIndex, leafIndex
}

// HypertreeSign is hypertree_sign.
func HypertreeSign(c *hash.Ctx, msg, skSeed []byte, treeIndex uint64, leafIndex uint32) []byte {
	if treeIndex >= 1<<hash.SphxTreeIndexBits || leafIndex >= 1<<xmssHeight {
		panic("slhdsa: hypertree position out of range")
	}
	sig := make([]byte, 0, HypertreeSignatureSize)
	m := append([]byte(nil), msg...)
	for j := 0; j < layers; j++ {
		layerSig, root := xmss.SignWithRoot(c, m, skSeed, leafIndex, uint8(j), treeIndex)
		sig = append(sig, layerSig...)
		m = root[:]
		leafIndex = uint32(treeIndex & (1<<xmssHeight - 1))
		treeIndex >>= xmssHeight
	}
	return sig
}

// HypertreeVerify is hypertree_verify.
func HypertreeVerify(c *hash.Ctx, msg, sig []byte, treeIndex uint64, leafIndex uint32, slRoot []byte) bool {
	if treeIndex >= 1<<hash.SphxTreeIndexBits || leafIndex >= 1<<xmssHeight {
		panic("slhdsa: hypertree position out of range")
	}
	if len(sig) != HypertreeSignatureSize {
		return false
	}
	node := msg
	for j := 0; j < layers; j++ {
		layerSig := sig[j*xmss.SignatureSize : (j+1)*xmss.SignatureSize]
		r := xmss.PubkeyFromSig(c, leafIndex, layerSig, node, uint8(j), treeIndex)
		node = r[:]
		leafIndex = uint32(treeIndex & (1<<xmssHeight - 1))
		treeIndex >>= xmssHeight
	}
	return hash.ConstantTimeEqual(node, slRoot)
}

func contextualize(ctx, msg []byte) []byte {
	out := make([]byte, 0, 2+len(ctx)+len(msg))
	out = append(out, 0, byte(len(ctx)))
	out = append(out, ctx...)
	return append(out, msg...)
}

// Sign is slh_dsa_sign. optRand nil selects the deterministic variant
// (pk_seed in its place); otherwise it must be 16 bytes.
func Sign(msg, ctx, skSeed, skPRF, pkSeed, slRoot, optRand []byte) ([]byte, error) {
	if len(ctx) > MaxContextLen {
		return nil, ErrContextTooLong
	}
	if optRand == nil {
		optRand = pkSeed
	}
	if len(optRand) != hash.N {
		return nil, errors.New("slhdsa: opt_rand must be 16 bytes")
	}
	c := hash.NewCtx(pkSeed)
	m := contextualize(ctx, msg)
	r := hash.PRFMsgSl(skPRF, optRand, m)
	forsDigest, treeIndex, leafIndex := DigestMessage(r[:], pkSeed, slRoot, m)
	forsSig := fors.Sign(c, forsDigest, skSeed, 0, treeIndex, leafIndex)
	forsPK := fors.PubkeyFromSig(c, forsSig, forsDigest, 0, treeIndex, leafIndex)
	htSig := HypertreeSign(c, forsPK[:], skSeed, treeIndex, leafIndex)
	out := make([]byte, 0, SignatureSize)
	out = append(out, r[:]...)
	out = append(out, forsSig...)
	return append(out, htSig...), nil
}

// Verify is slh_dsa_verify.
func Verify(msg, sig, ctx, pkSeed, slRoot []byte) bool {
	if len(ctx) > MaxContextLen || len(sig) != SignatureSize {
		return false
	}
	if len(pkSeed) != hash.N || len(slRoot) != hash.N {
		return false
	}
	c := hash.NewCtx(pkSeed)
	m := contextualize(ctx, msg)
	r := sig[:hash.N]
	forsSig := sig[hash.N : hash.N+fors.SignatureSize]
	htSig := sig[hash.N+fors.SignatureSize:]
	forsDigest, treeIndex, leafIndex := DigestMessage(r, pkSeed, slRoot, m)
	forsPK := fors.PubkeyFromSig(c, forsSig, forsDigest, 0, treeIndex, leafIndex)
	return HypertreeVerify(c, forsPK[:], htSig, treeIndex, leafIndex, slRoot)
}
