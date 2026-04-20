# SPHINCS+ W+C P+FP (§11)

A stateless hash-based signature scheme with:

- **WOTS+C** (§5) as the OTS at every hypertree layer, and
- **PORS+FP** (§10) at the bottom, replacing FORS as the few-time
  signature whose root is signed by the hypertree's leaf at `τ`.

## Construction

```
  for counter = 0, 1, 2, ...:                 (outer grinding, paper §11)
      R      ← PRFmsg(SK.prf, opt, m, counter)     (2n bytes, n=16 at L1)
      digest ← Hmsg(R, PK.seed, PK.root, m)        (SHA-512, 64 bytes)
      (τ, indices) ← HashToSubset(digest, H, k, h, t)    (Algorithm 1)
      if HashToSubset failed:   continue          (< k distinct indices)
      PORS+FP at ADRS(layer=0, tree=τ):
        • sks for the k indices
        • Octopus auth set
      if |auth| > m_max:   continue               (§10 Signing step 4)
      HT sign of PORS+FP root at hypertree leaf τ:
        • D × XMSS(WOTS+C) layers up to PK.root
      emit sig = R || PORS+FP embedded body || HT sig
```

## Key generation

```
SPHINCS+.genPK(PKseed, SKseed):
    return HT.genPK(PKseed, SKseed)            # root of the D-layer hypertree
```

`HT.genPK` is a recursive application of balanced XMSS (§7): each
layer is an XMSS tree of height `h/d` whose WOTS+C leaves sign the
roots of the layer below.

## Sign

```
SPHINCS+.sign(PKseed, SKseed, SKprf, opt, msg, PKroot):
    for counter in 0 .. 2^rBits - 1:
        R          = PRFmsgR(SKprf, opt, msg, counter)   # 2n bytes
        digest     = Hmsg(R, PKseed, PKroot, msg)
        (τ, I, ok) = HashToSubset(digest, tauBits=H, k, indexBits=h, t)
        if not ok: continue
        porsBase   = ADRS{layer: 0, tree: τ}
        porsBody   = PORS+FP.signEmbedded(PKseed, SKseed, I, porsBase)   # may signal Octopus-overflow
        if porsBody == ErrOctopusOverflow: continue
        porsRoot   = PORS+FP.pkFromSigEmbedded(PKseed, I, porsBody, porsBase)
        htSig      = HT.sign(PKseed, SKseed, porsRoot, τ)
        return R || porsBody || htSig
    FAIL
```

The grinding counter is folded into `PRFmsg` (paper §11: `R =
PRFmsg(SK.prf, opt, m, counter)`) and is NOT stored in the signature.
Each retry re-samples `R`, which re-derives `H_msg`, which re-picks
both `τ` and the PORS+FP indices in one shot — paper §10 Algorithm 1
extracts them from the same digest. Because `τ` changes every
attempt, the PORS+FP tree is re-built per attempt; at shipped
parameters `MMax` is chosen so the expected attempt count is ≈ 1.

## Verify

```
SPHINCS+.verify(PKseed, msg, sig, PKroot):
    (R, porsBody, htSig) = split(sig, 2n, PORS.EmbeddedSigSize(), HT.SigSize())
    digest       = Hmsg(R, PKseed, PKroot, msg)
    (τ, I, ok)   = HashToSubset(digest, tauBits=H, k, indexBits=h, t)
    if not ok:   FAIL
    porsBase     = ADRS{layer: 0, tree: τ}
    porsRoot     = PORS+FP.pkFromSigEmbedded(PKseed, I, porsBody, porsBase)
    return HT.verify(PKseed, porsRoot, htSig, τ, PKroot)
```

No outer counter is on the wire, so the verifier does not need to
reconstruct the signer's counter — it only reproduces `(τ, I)` from
the `R` that the signer committed to. A false from either PORS+FP or
HT verify fails the outer verify. No error detail is surfaced to
avoid leaking verifier state.

`SPHINCS+.pkFromSig(PKseed, msg, sig, hmsgPK)` is the same procedure
but returns the recovered HT top root (candidate `PK.root`) instead
of a bool — SHRINCS and SHRIMPS use this form, passing the composite
root as `hmsgPK` so the verifier can recover the instance pk without
it on the wire.

## Wire layout

```
sig = R (2n bytes) || PORS+FP embedded body || hypertree signature
```

The hypertree signature is `D` XMSS signatures concatenated in layer
order: the layer-0 XMSS sig first (the one that signs the PORS+FP
root), then each higher layer up to the root. Each XMSS signature is
`WOTS+C sig || auth path`.

## Test vectors

`test-vectors/sphincs.json` contains two kinds of cases:

- **`paper_parameter_set`** — pins `SigSize` and `TreeHeight`
  arithmetic against the paper oracle (SPHINCS-Parameters
  `costs.sage`). Under paper §11 outer grinding there is no additive
  correction: `SPHINCSParams.SigSize()` matches the oracle byte-exact.
- **`sphincs_roundtrip`** — pins byte-exact `(PKroot, sig)` for a
  tiny demo parameter set (H=4, D=2, k=3, a=3). Any divergence is a
  bug in outer grinding, `R` derivation (counter packing inside
  `PRFmsgR`), Algorithm 1 extraction of `(τ, I)`, PORS+FP embedded
  assembly, or hypertree layering.
