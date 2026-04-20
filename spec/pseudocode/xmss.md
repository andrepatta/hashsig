# XMSS (§7) and unbalanced XMSS (§B.3)

A Merkle tree whose leaves are compressed WOTS public keys. Two
geometries are supported:

- **Balanced XMSS** — a complete binary tree of height `h` with
  `2^h` leaves. Used inside SPHINCS+ hypertrees and SHRIMPS.
- **Unbalanced XMSS** — the left-filled "caterpillar" variant from
  §B.3 with `N` leaves at possibly non-power-of-two count. Used
  inside SHRINCS with WOTS+C leaves.

The enclosing ADRS `base` carries the hypertree layer and tree index;
this pseudocode overwrites the per-node type / height / index fields.

## Balanced XMSS

### Key generation

```
XMSS.genPK(PKseed, SKseed, base):
    for i in 0 .. 2^h - 1:
        leaves[i] = WOTS.genPK(PKseed, SKseed, base.withKeyPair(i))
    level = leaves
    for h' in 1 .. h:
        for j in 0 .. |level|/2 - 1:
            adrs = base.withType(TREE).withTreeHeight(h').withTreeIndex(j)
            next[j] = H(PKseed, adrs, level[2j], level[2j+1])
        level = next
    return level[0]       # the XMSS root
```

### Sign

```
XMSS.sign(PKseed, SKseed, msg, idx, base):
    leaves = [WOTS.genPK(PKseed, SKseed, base.withKeyPair(i)) for i in 0 .. 2^h - 1]
    authPath = []
    level = leaves
    cur = idx
    for h' in 0 .. h - 1:
        sibling = cur XOR 1
        authPath = authPath || level[sibling]
        level = tree-layer above (same loop as genPK)
        cur = cur >> 1
    wsig = WOTS.sign(PKseed, SKseed, msg, base.withKeyPair(idx))   # WOTS-TW or WOTS+C
    return wsig || authPath
```

### Verify

```
XMSS.pkFromSig(PKseed, msg, idx, sig, base):
    (wsig, authPath) = split(sig, WOTS.sigSize(), h · n)
    leaf = WOTS.pkFromSig(PKseed, msg, wsig, base.withKeyPair(idx))
    node = leaf
    cur = idx
    for h' in 0 .. h - 1:
        adrs = base.withType(TREE).withTreeHeight(h' + 1).withTreeIndex(cur >> 1)
        sib  = authPath[h' · n .. (h'+1) · n]
        node = (cur & 1 == 0) ? H(PKseed, adrs, node, sib)
                              : H(PKseed, adrs, sib, node)
        cur = cur >> 1
    return node            # candidate root; caller compares to the XMSS public key
```

## Unbalanced XMSS (§B.3)

The unbalanced tree encodes `N` leaves at possibly mixed depths. Let
`h = ⌈log₂ N⌉`. Leaves with index `q < N - 1` sit at depth `q + 1`
and have auth path of length `q + 1`; the deepest pair (indices `N-2`
and `N-1`) shares depth `h` and each has auth-path length `h`.

Unbalanced XMSS *requires* WOTS+C leaves — WOTS-TW parameters are
rejected at construction time.

### Auth-path length

```
UXMSS.authPathLen(q, N):
    if q < N - 1: return q + 1
    else:         return N - 1
```

### Sign

```
UXMSS.sign(PKseed, SKseed, msg, q, base):
    build the left-filled tree: every parent at depth k is H of its
    two children at depths k+1 (unless the right child is absent, in
    which case the parent inherits the left child).

    authPath = sibling values at each level above leaf q, in order
    from leaf-level up.

    wsig = WOTS+C.sign(PKseed, SKseed, msg, base.withKeyPair(q))
    return wsig || authPath
```

### Verify

As balanced XMSS, but walking `authPathLen(q, N)` levels instead of
`h`, and reading the per-level direction from the caterpillar layout.
Sig length mismatch is the first line of defense against wrong-index
submission.

## ADRS types used

```
WOTS_HASH = 0    leaf WOTS.genPK / pkFromSig
WOTS_PK   = 1    leaf pk compression
TREE      = 2    internal-node Merkle H calls
```
