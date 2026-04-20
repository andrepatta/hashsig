# Octopus (§C)

Given a set of revealed leaves in a Merkle tree, the naïve approach of
shipping one auth path per leaf reveals many redundant internal nodes.
Octopus computes the minimal authentication set — the multiset of
internal nodes a verifier needs, and no more — by walking the tree
bottom-up and discarding any sibling that is itself a member of the
current working set.

Two interfaces:

- `Octopus(indices, h)` — balanced tree of height `h`, leaves at
  depth `h`.
- `OctopusMixed(leaves, h)` — generalized variant where each entry
  specifies `(level, position)`; used inside PORS+FP over non-power-
  of-two left-filled trees.

Levels use the paper convention: root at level 0, leaves at level `h`
(or at the entry's specified depth for the mixed form).

## Pseudocode (generalized)

```
OctopusMixed(leaves, h):
    # leaves: list of (level, index) pairs, already de-duplicated and
    # sorted ascending by (level desc, index asc).
    working = leaves
    auth    = []
    while any node in working has level > 0:
        nextLevel = []
        i = 0
        while i < |working|:
            node = working[i]
            parent = (node.level - 1, node.index >> 1)
            # Check whether the sibling is either already in `working`
            # (so no auth bytes needed) or must be exposed.
            siblingIdx = node.index XOR 1
            if i + 1 < |working| and working[i+1] == (node.level, siblingIdx):
                # both children present — coalesce
                nextLevel.append(parent)
                i += 2
            else:
                auth.append((node.level, siblingIdx))
                nextLevel.append(parent)
                i += 1
        working = dedupSort(nextLevel)
    return auth
```

## Worked example (paper §C Fig 21)

Balanced tree of height 3, revealed leaves `{0, 3, 6}` at level 3:

```
level 0:                root
                       /    \
level 1:       0               1
              / \             / \
level 2:     0   1           2   3
            /|   |\         /|   |\
level 3:   0 1   2 3       4 5   6 7      ← leaves

revealed: 0, 3, 6                          (at level 3)
auth set: (3,1) (3,2) (3,7) (2,2)          (4 nodes)
```

Reading the auth set back: sibling of leaf 0 is (3,1); sibling of
leaf 3 is (3,2); sibling of leaf 6 is (3,7); and at level 2 the
parent of {6,7} has no neighbor in the working set so (2,2) is
exposed. The parent of {0,1} and the parent of {2,3} coalesce at level
2, and everything above levels out to a single parent at level 1 that
coalesces again to the root — no further auth bytes needed.

## Output order (canonical)

The auth set output order is:

1. Primary key: level descending (leaves first).
2. Secondary key: index ascending.

Signer and verifier must emit identical orders so the wire layout is
byte-exact across implementations. The Go reference enforces this
ordering explicitly; language ports must match.

## Test vectors

`test-vectors/octopus.json` pins the paper §C Fig 21 example plus the
mixed-depth cases (empty auth set for a fully-revealed unbalanced
tree, single-leaf revelation at mixed depth, etc.). Any port that
disagrees with these vectors is non-conformant.
