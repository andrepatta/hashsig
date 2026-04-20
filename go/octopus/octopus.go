// Octopus (§C) — the batched authentication-path algorithm from
// Kudinov & Nick, "Hash-based Signature Schemes for Bitcoin" (IACR
// eprint 2025/2203, Revision 2025-12-05).
//
// Given k leaves revealed in a Merkle tree, the naïve approach of
// shipping one auth path per leaf reveals many redundant internal
// nodes. Octopus computes the minimal authentication set — the
// multiset of internal nodes a verifier needs, and no more — by
// walking the tree bottom-up and discarding any sibling that is
// itself a member of the working set.
//
// This generalized form (OctopusMixed) handles leaves at possibly
// different depths, which arises when PORS+FP is instantiated over a
// non-power-of-two left-filled tree (t = k · 2^a with k not a power of
// 2): bottom leaves share full sibling pairs while direct leaves sit
// one level up.

package octopus

// OctopusNode names a node in the Merkle tree. Level counts from the
// root (level 0 = root, level h = deepest leaves). Index is the node's
// position within its level.
type OctopusNode struct {
	Level uint32
	Index uint32
}

// Octopus returns the minimal authentication set for a set of leaf
// indices in a balanced Merkle tree of height `h` — compatibility
// wrapper preserving the pre-unbalanced API signature.
//
// Internally dispatches to OctopusMixed after mapping each leaf to
// (level=h, pos=i).
//
// Panics if `indices` is not strictly ascending.
func Octopus(indices []uint32, h int) []OctopusNode {
	for i := 1; i < len(indices); i++ {
		if indices[i] <= indices[i-1] {
			panic("octopus: indices must be strictly ascending")
		}
	}
	coords := make([]OctopusNode, len(indices))
	for i, idx := range indices {
		coords[i] = OctopusNode{Level: uint32(h), Index: idx}
	}
	return OctopusMixed(coords, h)
}

// OctopusMixed returns the minimal authentication set for a set of
// leaves living at possibly-different depths in an unbalanced Merkle
// tree of height `h`. `leaves` is a list of (level, pos) entries — the
// caller must supply them from PORSParams.leafCoords. The output has
// the paper's canonical order: first the siblings discovered at the
// deepest level (ascending by position), then at the next level up, etc.
//
// Panics if `leaves` contains duplicates or non-leaf entries at levels
// outside [0, h].
func OctopusMixed(leaves []OctopusNode, h int) []OctopusNode {
	if len(leaves) == 0 {
		return nil
	}

	// Working set: (level, pos) pairs currently known. Invariant: sorted
	// by (level desc, pos asc) and deduped.
	cur := make([]OctopusNode, len(leaves))
	copy(cur, leaves)
	sortNodesDeepFirst(cur)
	cur = dedupeNodes(cur)

	var auth []OctopusNode

	// Process each level from deepest down to 1; at each step, pair-merge
	// all nodes currently at that level into parents one level shallower.
	for level := h; level >= 1; level-- {
		var atLevel, above []OctopusNode
		for _, n := range cur {
			if int(n.Level) == level {
				atLevel = append(atLevel, n)
			} else {
				above = append(above, n)
			}
		}
		// atLevel is already ascending by position (inherited from cur's
		// sort order: within a given level, positions appear ascending).

		var parents []OctopusNode
		i := 0
		for i < len(atLevel) {
			x := atLevel[i]
			sibPos := x.Index ^ 1
			parent := OctopusNode{Level: uint32(level - 1), Index: x.Index / 2}
			if i+1 < len(atLevel) && atLevel[i+1].Index == sibPos {
				parents = append(parents, parent)
				i += 2
			} else {
				auth = append(auth, OctopusNode{Level: uint32(level), Index: sibPos})
				parents = append(parents, parent)
				i++
			}
		}
		// Merge parents into above, then re-sort+dedupe for next iteration.
		merged := append(above, parents...)
		sortNodesDeepFirst(merged)
		cur = dedupeNodes(merged)
	}
	return auth
}

// sortNodesDeepFirst sorts ascending by (h - level) — i.e. deepest
// nodes first — ties broken by Index ascending.
func sortNodesDeepFirst(a []OctopusNode) {
	for i := 1; i < len(a); i++ {
		v := a[i]
		j := i - 1
		for j >= 0 && nodeLess(v, a[j]) {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = v
	}
}

// nodeLess returns true if a should precede b in our canonical order:
// deeper (higher Level) first; within the same level, lower Index first.
func nodeLess(a, b OctopusNode) bool {
	if a.Level != b.Level {
		return a.Level > b.Level
	}
	return a.Index < b.Index
}

func dedupeNodes(a []OctopusNode) []OctopusNode {
	if len(a) <= 1 {
		return a
	}
	out := a[:1]
	for i := 1; i < len(a); i++ {
		if a[i] != a[i-1] {
			out = append(out, a[i])
		}
	}
	return out
}
