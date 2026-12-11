package xmss

import (
	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/wotstw"
)

const (
	height = hash.SphxXmssHeight

	// SignatureSize is the byte length of an XMSS signature: a WOTS-TW
	// signature followed by the authentication path.
	SignatureSize = hash.SphxXmssSignatureSize
)

// subtree returns every node of the subtree rooted at (index, h): levels[k]
// holds the 2^(h-k) nodes at height k, left to right.
func subtree(c *hash.Ctx, skSeed []byte, index, h uint32, layer uint8, tree uint64) [][]hash.Node {
	levels := make([][]hash.Node, h+1)
	width := 1 << h
	leaves := make([]hash.Node, width)
	first := index << h
	hash.ParallelFill(width, func(i int) {
		leaves[i] = wotstw.PubkeyGen(c, skSeed, layer, tree, first+uint32(i))
	})
	levels[0] = leaves
	for k := uint32(1); k <= h; k++ {
		prev := levels[k-1]
		cur := make([]hash.Node, len(prev)/2)
		base := (index << (h - k))
		for j := range cur {
			cur[j] = c.H(hash.XmssTree(layer, tree, k, base+uint32(j)), prev[2*j][:], prev[2*j+1][:])
		}
		levels[k] = cur
	}
	return levels
}

// Node is xmss_node: the node at (nodeIndex, nodeHeight) of the XMSS tree
// at (layer, tree). Requires nodeHeight <= SPHX_XMSS_HEIGHT and
// nodeIndex < 2^(SPHX_XMSS_HEIGHT - nodeHeight).
func Node(c *hash.Ctx, skSeed []byte, nodeIndex, nodeHeight uint32, layer uint8, tree uint64) hash.Node {
	if nodeHeight > height || nodeIndex >= 1<<(height-nodeHeight) {
		panic("xmss: node position out of range")
	}
	levels := subtree(c, skSeed, nodeIndex, nodeHeight, layer, tree)
	return levels[nodeHeight][0]
}

// SignWithRoot is xmss_sign, also returning the tree root, which the
// hypertree needs as the message of the next layer.
func SignWithRoot(c *hash.Ctx, msg, skSeed []byte, keypair uint32, layer uint8, tree uint64) ([]byte, hash.Node) {
	if keypair >= 1<<height {
		panic("xmss: keypair index out of range")
	}
	levels := subtree(c, skSeed, 0, height, layer, tree)
	sig := make([]byte, 0, SignatureSize)
	sig = append(sig, wotstw.Sign(c, msg, skSeed, layer, tree, keypair)...)
	for j := uint32(0); j < height; j++ {
		sib := levels[j][(keypair>>j)^1]
		sig = append(sig, sib[:]...)
	}
	return sig, levels[height][0]
}

// Sign is xmss_sign.
func Sign(c *hash.Ctx, msg, skSeed []byte, keypair uint32, layer uint8, tree uint64) []byte {
	sig, _ := SignWithRoot(c, msg, skSeed, keypair, layer, tree)
	return sig
}

// PubkeyFromSig is xmss_pubkey_from_sig. sig must be SignatureSize bytes.
func PubkeyFromSig(c *hash.Ctx, keypair uint32, sig, msg []byte, layer uint8, tree uint64) hash.Node {
	if keypair >= 1<<height {
		panic("xmss: keypair index out of range")
	}
	if len(sig) != SignatureSize {
		panic("xmss: signature has wrong length")
	}
	node := wotstw.PubkeyFromSig(c, sig[:wotstw.SignatureSize], msg, layer, tree, keypair)
	auth := sig[wotstw.SignatureSize:]
	for k := uint32(0); k < height; k++ {
		parent := hash.XmssTree(layer, tree, k+1, keypair>>(k+1))
		sib := auth[k*hash.N : (k+1)*hash.N]
		if (keypair>>k)&1 == 1 {
			node = c.H(parent, sib, node[:])
		} else {
			node = c.H(parent, node[:], sib)
		}
	}
	return node
}
