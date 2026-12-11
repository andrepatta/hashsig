package fxmss

import (
	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/wotsc"
)

const (
	// Height is FXMSS_HEIGHT: the fixed height of the root and the maximum
	// leaf depth.
	Height = hash.FxmssHeight

	// ShapeUnbalanced is FXMSS_SHAPE_UNBALANCED (UXMSS).
	ShapeUnbalanced = hash.FxmssShapeUnbalanced
	// ShapeBalanced is FXMSS_SHAPE_BALANCED (BXMSS).
	ShapeBalanced = hash.FxmssShapeBalanced

	// Balanced subtrees up to this height are built leaf-parallel in one
	// pass; taller ones recurse into their two children first.
	maxFlatHeight = 16
)

// SignatureSize returns the FXMSS signature length for a leaf at
// leafHeight: a WOTS+C signature plus one node per level of depth.
func SignatureSize(leafHeight uint8) int {
	return wotsc.SignatureSize + hash.N*(Height-int(leafHeight))
}

func checkStructure(shape, depth uint8) {
	if shape != ShapeUnbalanced && shape != ShapeBalanced {
		panic("fxmss: unknown tree shape")
	}
	if shape == ShapeBalanced && int(depth) > hash.FxmssIndexBits {
		panic("fxmss: balanced depth exceeds the index width")
	}
}

func isLeaf(index uint64, nodeDepth int, shape, depth uint8) bool {
	return nodeDepth == int(depth) || (shape == ShapeUnbalanced && index == 1)
}

// Node is fxmss_node: the node at (nodeIndex, nodeHeight) of the FXMSS tree
// with the given shape and depth. nodeHeight is FXMSS_HEIGHT minus the
// node's depth.
func Node(c *hash.Ctx, skSeed []byte, nodeIndex uint64, nodeHeight uint8, shape, depth uint8) hash.Node {
	checkStructure(shape, depth)
	nodeDepth := Height - int(nodeHeight)
	if nodeDepth > int(depth) {
		panic("fxmss: node below the tree depth")
	}
	if nodeDepth < 64 && nodeIndex >= uint64(1)<<nodeDepth {
		panic("fxmss: node index out of range")
	}
	if shape == ShapeUnbalanced && nodeIndex > 1 {
		panic("fxmss: unbalanced node off the spine")
	}
	if isLeaf(nodeIndex, nodeDepth, shape, depth) {
		return wotsc.PubkeyGen(c, skSeed, nodeHeight, nodeIndex, shape, depth)
	}
	if shape == ShapeUnbalanced {
		return spine(c, skSeed, nodeDepth, depth)
	}
	return balanced(c, skSeed, nodeIndex, nodeDepth, depth)
}

// spine computes the unbalanced spine node at nodeDepth (index 0). Its
// leaves are the right children at depths nodeDepth+1..depth and the
// leftmost node at depth; they are generated in parallel and folded
// bottom-up.
func spine(c *hash.Ctx, skSeed []byte, nodeDepth int, depth uint8) hash.Node {
	d := int(depth)
	n := d - nodeDepth
	// right[k] is the right child (index 1) at depth nodeDepth+1+k.
	right := make([]hash.Node, n)
	var bottom hash.Node
	hash.ParallelFill(n+1, func(i int) {
		if i == n {
			bottom = wotsc.PubkeyGen(c, skSeed, uint8(Height-d), 0, ShapeUnbalanced, depth)
			return
		}
		h := uint8(Height - (nodeDepth + 1 + i))
		right[i] = wotsc.PubkeyGen(c, skSeed, h, 1, ShapeUnbalanced, depth)
	})
	node := bottom
	for k := n - 1; k >= 0; k-- {
		parentDepth := nodeDepth + k
		node = c.H(hash.FxmssTree(uint8(Height-parentDepth), 0), node[:], right[k][:])
	}
	return node
}

// balanced computes the balanced-tree node at (index, nodeDepth).
func balanced(c *hash.Ctx, skSeed []byte, index uint64, nodeDepth int, depth uint8) hash.Node {
	sh := int(depth) - nodeDepth
	h := uint8(Height - nodeDepth)
	if sh > maxFlatHeight {
		l := Node(c, skSeed, index<<1, h-1, ShapeBalanced, depth)
		r := Node(c, skSeed, index<<1+1, h-1, ShapeBalanced, depth)
		return c.H(hash.FxmssTree(h, index), l[:], r[:])
	}
	leafHeight := uint8(Height - int(depth))
	width := 1 << sh
	first := index << sh
	level := make([]hash.Node, width)
	hash.ParallelFill(width, func(i int) {
		level[i] = wotsc.PubkeyGen(c, skSeed, leafHeight, first+uint64(i), ShapeBalanced, depth)
	})
	for k := 1; k <= sh; k++ {
		next := make([]hash.Node, len(level)/2)
		base := index << (sh - k)
		for j := range next {
			next[j] = c.H(hash.FxmssTree(leafHeight+uint8(k), base+uint64(j)), level[2*j][:], level[2*j+1][:])
		}
		level = next
	}
	return level[0]
}

// Sign is fxmss_sign: a WOTS+C signature by the leaf at (leafIndex,
// leafHeight) followed by its authentication path.
func Sign(c *hash.Ctx, digest, skSeed []byte, leafIndex uint64, leafHeight uint8, shape, depth uint8) ([]byte, error) {
	checkStructure(shape, depth)
	leafDepth := Height - int(leafHeight)
	if leafDepth < 1 || leafDepth > int(depth) {
		panic("fxmss: leaf depth out of range")
	}
	if leafDepth < 64 && leafIndex >= uint64(1)<<leafDepth {
		panic("fxmss: leaf index out of range")
	}
	if !isLeaf(leafIndex, leafDepth, shape, depth) {
		panic("fxmss: position is not a leaf of this tree")
	}
	sig, err := wotsc.Sign(c, digest, skSeed, leafHeight, leafIndex, shape, depth)
	if err != nil {
		return nil, err
	}
	auth := make([]hash.Node, leafDepth)
	for level := 0; level < leafDepth; level++ {
		auth[level] = Node(c, skSeed, (leafIndex>>level)^1, leafHeight+uint8(level), shape, depth)
	}
	out := make([]byte, 0, SignatureSize(leafHeight))
	out = append(out, sig...)
	for i := range auth {
		out = append(out, auth[i][:]...)
	}
	return out, nil
}

// PubkeyFromSig is fxmss_pubkey_from_sig. It returns ok=false if the
// WOTS+C counter is invalid. len(sig) must equal SignatureSize(leafHeight).
func PubkeyFromSig(c *hash.Ctx, leafIndex uint64, leafHeight uint8, sig, digest []byte) (hash.Node, bool) {
	if len(sig) != SignatureSize(leafHeight) {
		panic("fxmss: signature has wrong length")
	}
	node, ok := wotsc.PubkeyFromSig(c, sig[:wotsc.SignatureSize], digest, leafHeight, leafIndex)
	if !ok {
		return hash.Node{}, false
	}
	auth := sig[wotsc.SignatureSize:]
	leafDepth := Height - int(leafHeight)
	for level := 0; level < leafDepth; level++ {
		ancestor := leafIndex >> level
		parent := hash.FxmssTree(leafHeight+uint8(level)+1, ancestor>>1)
		sib := auth[level*hash.N : (level+1)*hash.N]
		if ancestor&1 == 0 {
			node = c.H(parent, node[:], sib)
		} else {
			node = c.H(parent, sib, node[:])
		}
	}
	return node, true
}
