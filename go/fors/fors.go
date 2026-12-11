package fors

import (
	"github.com/andrepatta/hashsig/go/internal/hash"
)

const (
	treeHeight = hash.SphxForsHeight
	treeCount  = hash.SphxForsCount

	// DigestSize is the byte length of a FORS message digest.
	DigestSize = hash.ForsDigestSize
	// SignatureSize is the byte length of a FORS signature.
	SignatureSize = hash.ForsSignatureSize
)

// SkGen is fors_sk_gen. nodeIndex is forest-wide: leaf l of tree t has
// index t*2^SPHX_FORS_HEIGHT + l.
func SkGen(c *hash.Ctx, skSeed []byte, layer uint8, tree uint64, keypair, nodeIndex uint32) hash.Node {
	return c.PRF(skSeed, hash.ForsPrf(layer, tree, keypair, nodeIndex))
}

func leaf(c *hash.Ctx, skSeed []byte, layer uint8, tree uint64, keypair, nodeIndex uint32) hash.Node {
	sk := SkGen(c, skSeed, layer, tree, keypair, nodeIndex)
	return c.F(hash.ForsTree(layer, tree, keypair, 0, nodeIndex), sk[:])
}

// subtree returns every node of the subtree rooted at forest-wide
// (index, h); levels[k] holds the nodes at height k, left to right.
func subtree(c *hash.Ctx, skSeed []byte, index, h uint32, layer uint8, tree uint64, keypair uint32) [][]hash.Node {
	levels := make([][]hash.Node, h+1)
	width := 1 << h
	leaves := make([]hash.Node, width)
	first := index << h
	hash.ParallelFill(width, func(i int) {
		leaves[i] = leaf(c, skSeed, layer, tree, keypair, first+uint32(i))
	})
	levels[0] = leaves
	for k := uint32(1); k <= h; k++ {
		prev := levels[k-1]
		cur := make([]hash.Node, len(prev)/2)
		base := index << (h - k)
		for j := range cur {
			cur[j] = c.H(hash.ForsTree(layer, tree, keypair, k, base+uint32(j)), prev[2*j][:], prev[2*j+1][:])
		}
		levels[k] = cur
	}
	return levels
}

// Node is fors_node. Requires nodeHeight <= SPHX_FORS_HEIGHT and
// nodeIndex < SPHX_FORS_COUNT * 2^(SPHX_FORS_HEIGHT - nodeHeight).
func Node(c *hash.Ctx, skSeed []byte, nodeIndex, nodeHeight uint32, layer uint8, tree uint64, keypair uint32) hash.Node {
	if nodeHeight > treeHeight || nodeIndex >= treeCount<<(treeHeight-nodeHeight) {
		panic("fors: node position out of range")
	}
	return subtree(c, skSeed, nodeIndex, nodeHeight, layer, tree, keypair)[nodeHeight][0]
}

func indexes(digest []byte) []uint64 {
	if len(digest) != DigestSize {
		panic("fors: digest has wrong length")
	}
	return hash.Base2b(digest, treeHeight, treeCount)
}

// Sign is fors_sign.
func Sign(c *hash.Ctx, digest, skSeed []byte, layer uint8, tree uint64, keypair uint32) []byte {
	idx := indexes(digest)
	sig := make([]byte, SignatureSize)
	for i := 0; i < treeCount; i++ {
		levels := subtree(c, skSeed, uint32(i), treeHeight, layer, tree, keypair)
		leafIdx := uint32(idx[i])
		treeIdx := uint32(i)<<treeHeight + leafIdx
		off := i * hash.N * (treeHeight + 1)
		sk := SkGen(c, skSeed, layer, tree, keypair, treeIdx)
		copy(sig[off:], sk[:])
		for j := 0; j < treeHeight; j++ {
			sib := levels[j][(leafIdx>>j)^1]
			copy(sig[off+hash.N*(j+1):], sib[:])
		}
	}
	return sig
}

// Pubkey computes the FORS public key of the keypair from sk_seed, by
// building all SPHX_FORS_COUNT trees. It equals PubkeyFromSig of every
// valid signature by the keypair; slhdsa.Sign compares the two as a
// fault countermeasure.
func Pubkey(c *hash.Ctx, skSeed []byte, layer uint8, tree uint64, keypair uint32) hash.Node {
	var roots [treeCount * hash.N]byte
	for i := 0; i < treeCount; i++ {
		r := Node(c, skSeed, uint32(i), treeHeight, layer, tree, keypair)
		copy(roots[i*hash.N:], r[:])
	}
	return c.Tk(hash.ForsRoots(layer, tree, keypair), roots[:])
}

// PubkeyFromSig is fors_pubkey_from_sig. sig must be SignatureSize bytes.
func PubkeyFromSig(c *hash.Ctx, sig, digest []byte, layer uint8, tree uint64, keypair uint32) hash.Node {
	if len(sig) != SignatureSize {
		panic("fors: signature has wrong length")
	}
	idx := indexes(digest)
	var roots [treeCount * hash.N]byte
	for i := 0; i < treeCount; i++ {
		off := i * hash.N * (treeHeight + 1)
		treeIdx := uint32(i)<<treeHeight + uint32(idx[i])
		node := c.F(hash.ForsTree(layer, tree, keypair, 0, treeIdx), sig[off:off+hash.N])
		for j := uint32(0); j < treeHeight; j++ {
			parent := hash.ForsTree(layer, tree, keypair, j+1, treeIdx>>(j+1))
			so := off + hash.N*int(j+1)
			sib := sig[so : so+hash.N]
			if (treeIdx>>j)&1 == 1 {
				node = c.H(parent, sib, node[:])
			} else {
				node = c.H(parent, node[:], sib)
			}
		}
		copy(roots[i*hash.N:], node[:])
	}
	return c.Tk(hash.ForsRoots(layer, tree, keypair), roots[:])
}
