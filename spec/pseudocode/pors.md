# PORS+FP (§10)

A few-time signature (the bottom layer of SPHINCS+ W+C P+FP) replacing
FORS. PORS+FP uses ONE Merkle tree of `t = k · 2^a` leaves. When `k`
is a power of two the tree is balanced (height `h = log₂ t`). Otherwise
the tree is "left-filled": with `h = ⌈log₂ t⌉`, `p = 2^(h-1)`,
`L = t - p`, `x = 2L` — the first `x` leaves sit at depth `h` as full
sibling pairs and the remaining `p - L` leaves sit one level up at
depth `h - 1` as "direct" leaves.

A message hash selects `k` distinct leaves to reveal; their auth paths
share internal nodes, so the signer runs the Octopus algorithm
(§C, generalized for mixed depths) and accepts the auth set only if
it fits under a bound `m_max`. When embedded inside SPHINCS+, the
retry loop lives at the outer SPHINCS+ layer (§11: resample `R`);
the PORS+FP body carries no counter of its own. Standalone
(non-embedded) PORS+FP keeps an internal counter salt that is
written to the signature.

## HashToSubset

```
HashToSubset(digest, tauBits, k, indexBits, t):
    if len(digest) · 8 < tauBits + k · indexBits: FAIL
    # 1. extract the tau prefix (may be zero-width)
    tau = uint_read_MSB_first(digest, 0, tauBits)
    # 2. read indexBits-wide blocks, MSB-first, skipping duplicates
    #    and blocks ≥ t (the out-of-range rejection makes t non-power-of-2 safe).
    seen = {}
    out  = []
    pos  = tauBits
    while pos + indexBits <= len(digest) · 8 and |out| < k:
        v = uint_read_MSB_first(digest, pos, indexBits)
        pos += indexBits
        if v < t and v not in seen:
            seen.add(v); out.append(v)
    if |out| < k: FAIL
    return (tau, sortAsc(out), OK)
```

## Sign (embedded mode, used inside SPHINCS+)

Paper §10 Signing + §11: the SPHINCS+ outer layer has already
extracted `(τ, indices)` from `H_msg` via Algorithm 1. The PORS+FP
embedded body uses those indices directly — no inner counter.

```
PORS+FP.signEmbedded(PKseed, SKseed, indices, base):
    leaves  = leafCoordsList(indices)   # map user-indices → (level, pos) pairs
    authSet = OctopusMixed(leaves, h)
    if |authSet| > m_max: return ErrOctopusOverflow    # outer caller resamples R
    nodes   = buildTree(PKseed, SKseed, base)          # O(t); only on the winning attempt
    return assemble(indices, authSet, nodes)
```

Returning `ErrOctopusOverflow` is how the outer SPHINCS+ layer learns
to bump its grinding counter (paper §10 Signing step 4: "if |S| >
m_max: Go to step 1" — step 1 resamples `R`).

## Wire layout (embedded-mode body)

```
[k · n bytes revealed secret keys, indices in HashToSubset sort order]
[m_max · n bytes Octopus auth-node values, padded with zero entries
  if |authSet| < m_max]
```

No counter: `R` at the outer SPHINCS+ layer is the only randomness
on the wire, and it encodes the winning grinding attempt implicitly.

## Verify

```
PORS+FP.pkFromSigEmbedded(PKseed, indices, sig, base):
    skVals   = sig[0 .. k·n]
    authVals = sig[k·n .. end]                        # m_max · n bytes, possibly padded
    leaves   = leafCoordsList(indices)
    authSet  = OctopusMixed(leaves, h)
    if |authSet| > m_max: FAIL
    return walkToRoot(PKseed, base, indices, skVals, authSet, authVals)
```

The caller must pass the same `indices` the outer SPHINCS+ layer
extracted from `H_msg` via Algorithm 1; sort order is ascending
distinct (the order `HashToSubset` returns).

## Standalone PORS+FP

When PORS+FP runs standalone (no SPHINCS+ wrapping, e.g. for
primitive KATs), the signer owns its own grinding loop and writes
the winning counter at the front of the body:

```
[⌈rBits/8⌉ bytes counter BE]
[k · n bytes revealed secret keys]
[m_max · n bytes Octopus auth-node values, padded]
```

The standalone verifier reads the counter, re-derives the digest via
`Hmsg(counter-salt, ...)`, runs Algorithm 1 to recover indices, then
completes the auth-path walk. Standalone Sign/PKFromSig paths are
independent of the embedded-mode logic.

## Auxiliary

- `leafCoordsList(indices)` maps user indices `i ∈ [0, t)` to
  `(level, pos)` pairs per the balanced or left-filled layout.
- `walkToRoot` reconstructs the candidate root by consuming the
  revealed `skVals` and `authVals` along the Octopus-prescribed walk.

## ADRS types used

PORS+FP operates at hypertree layer 0, tree index τ, with
type-specific calls to `F`, `H`, and the custom domain separation for
`innerDigest`. See the reference implementation for the exact types.
