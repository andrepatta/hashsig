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

// ErrFaultDetected reports that a fault countermeasure found two
// computations of the same value disagreeing. No signature is returned.
var ErrFaultDetected = errors.New("slhdsa: computation fault detected; no signature released")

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

// HypertreeSign is hypertree_sign, with the fault countermeasure of BIP
// "Computation Faults". Each XMSS root below the top layer is the message
// a WOTS-TW key of the next layer signs; a faulty root would make that
// one-time key sign a second value. HypertreeSign therefore builds every
// such tree twice, independently, and compares the roots, and compares
// the top-layer root with slRoot, the cached root from the secret key. It
// returns ErrFaultDetected on any mismatch.
func HypertreeSign(c *hash.Ctx, msg, skSeed []byte, treeIndex uint64, leafIndex uint32, slRoot []byte) ([]byte, error) {
	if treeIndex >= 1<<hash.SphxTreeIndexBits || leafIndex >= 1<<xmssHeight {
		panic("slhdsa: hypertree position out of range")
	}
	sig := make([]byte, 0, HypertreeSignatureSize)
	m := append([]byte(nil), msg...)
	for j := 0; j < layers; j++ {
		layerSig, root := xmss.SignWithRoot(c, m, skSeed, leafIndex, uint8(j), treeIndex)
		if j < layers-1 {
			again := xmss.Node(c, skSeed, 0, xmssHeight, uint8(j), treeIndex)
			if !hash.ConstantTimeEqual(again[:], root[:]) {
				return nil, ErrFaultDetected
			}
		} else if !hash.ConstantTimeEqual(root[:], slRoot) {
			return nil, ErrFaultDetected
		}
		sig = append(sig, layerSig...)
		m = root[:]
		leafIndex = uint32(treeIndex & (1<<xmssHeight - 1))
		treeIndex >>= xmssHeight
	}
	return sig, nil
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
//
// Sign applies the fault countermeasures of BIP "Computation Faults": the
// FORS public key, which the bottom-layer WOTS-TW key signs, is computed
// both from the FORS signature and from the secret key; every hypertree
// root is checked as described at HypertreeSign; and the finished
// signature is verified. Any mismatch returns ErrFaultDetected and no
// signature. Without faults the output is exactly slh_dsa_sign's.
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
	if again := fors.Pubkey(c, skSeed, 0, treeIndex, leafIndex); !hash.ConstantTimeEqual(again[:], forsPK[:]) {
		return nil, ErrFaultDetected
	}
	htSig, err := HypertreeSign(c, forsPK[:], skSeed, treeIndex, leafIndex, slRoot)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, SignatureSize)
	out = append(out, r[:]...)
	out = append(out, forsSig...)
	out = append(out, htSig...)
	if !Verify(msg, out, ctx, pkSeed, slRoot) {
		return nil, ErrFaultDetected
	}
	return out, nil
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
