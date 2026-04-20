# Hybrid SHRINCS + SHRIMPS

## Status

Design note only. Jonas Nick's proposal for a SHRINCS + SHRIMPS
hybrid appears as a single paragraph in Delving thread 2355 without
a concrete commitment structure, wire format, or verifier dispatch
mechanism. This note sketches an implementation-ready construction
so hashsig (or a downstream consumer) can proceed without
re-deriving the design from scratch. Nothing in `go/` implements
this scheme; the construction here is a hashsig-derived proposal
that any subsequent refinement from Jonas should override.

## Motivation (Jonas Nick, Delving thread 2355)

> SHRINCS already assumes stateful wallets, so SHRIMPS can be
> combined with SHRINCS: the primary device uses SHRINCS's efficient
> stateful path (~324-byte signatures), while any backup device uses
> the SHRIMPS compact path instead of falling back to full stateless
> signatures.

The practical outcome: per-UTXO signing-cost distribution across a
multi-device wallet becomes {primary: ~324 B, backup: ~2.5 KB}
instead of {primary: ~324 B, backup: ~4 KB (SHRINCS stateless
fallback)}. Recovery from total loss of all stateful devices still
requires the full SHRINCS stateless fallback; the hybrid only
improves the warm-backup case.

## Participants and signing paths

Three public-key roots go into the hybrid pk:

- `pk_stateful` — 16 B root of the primary device's unbalanced-XMSS
  tree (SHRINCS §B.3).
- `pk_stateless` — 16 B root of the SHRINCS stateless fallback
  SPHINCS+ instance (fallback params per `spec/parameters.md`).
- `pk_compact` — 16 B root of the SHRIMPS compact SPHINCS+ instance
  (compact params, q_s = 2^10 per `spec/parameters.md`).

Three signing paths, in preference order:

1. **SHRINCS stateful** (primary device, within UXMSS budget): UXMSS
   leaf sig. Smallest body.
2. **SHRIMPS compact** (backup device, within per-device budget):
   SPHINCS+ compact sig. Medium body.
3. **SHRINCS stateless** (deep recovery when every stateful device
   has lost state): SPHINCS+ fallback sig. Largest body.

A wallet implementation routes signing to whichever path the
initiating device's capability + state allow. The hybrid verifier
accepts any of the three — that is the whole point.

## Commitment structure

The public key must commit to all three roots `(pk_stateful,
pk_stateless, pk_compact)` under one 16-byte digest. Four candidate
structures, each with its own overhead profile:

### Option A — flat 3-way hash

```
composite = H(pk_stateful || pk_stateless || pk_compact)
```

Every path carries the other two roots as 16 B siblings. Overhead:
32 B on every path. Simple but symmetric — no path gets a discount.

### Option B — nested, stateful paired outside

```
composite = H(pk_stateful || H(pk_stateless || pk_compact))
```

- Stateful path: 1 sibling (the inner-hash, 16 B).
- Stateless path: 2 siblings (pk_compact + pk_stateful, 32 B).
- Compact path: 2 siblings (pk_stateless + pk_stateful, 32 B).

Best for primary-device-dominates traffic: the ~324-byte SHRINCS
stateful path stays closest to its base size.

### Option C — nested, SHRINCS pair inside

```
composite = H(H(pk_stateful || pk_stateless) || pk_compact)
```

Equivalent to: "the SHRINCS composite root plus the SHRIMPS compact
root."

- Stateful path: 2 siblings (pk_stateless + pk_compact, 32 B).
- Stateless path: 2 siblings (pk_stateful + pk_compact, 32 B).
- Compact path: 1 sibling (the SHRINCS composite, 16 B).

Reuses the existing SHRINCS composite verbatim — migrates cleanly
from a non-hybrid SHRINCS deployment by appending `pk_compact` to
the outer hash.

### Option D — flat but tagged

Same as A, but commit to a 1-byte scheme tag per root:

```
composite = H(0x00 || pk_stateful || 0x01 || pk_stateless || 0x02 || pk_compact)
```

No overhead win over A; only useful if there's a reason to bind each
root to its scheme type (there isn't — path-dispatch handles that
already).

**Recommendation:** Option B. The primary-device stateful path is the
hot traffic lane and the one the hybrid was designed to make
attractive. B keeps that path's wire overhead at 16 B (matching plain
SHRINCS stateful) and pays the 32-byte penalty on the rarer stateless
and backup-device paths.

## Wire formats (under Option B)

```
hybrid stateful body:
  [UXMSS signature bytes][16 B H(pk_stateless || pk_compact)]
  — identical shape to plain SHRINCS stateful; only the 16 B tail
  is the inner hash instead of pk_stateless.

hybrid stateless body:
  [SPHINCS+ fallback sig][16 B pk_compact][16 B pk_stateful]

hybrid compact body:
  [SPHINCS+ compact sig][16 B pk_stateless][16 B pk_stateful]
```

## Dispatch

Plain SHRINCS and plain SHRIMPS dispatch by length alone. The hybrid
has three bodies, and at shipped parameters **length alone is not
sufficient**:

```
stateful body(q)      = 292 + 16·(q+1) + 16 = 308 + 16·(q+1)
                        — ranges over [324, 4052] for q ∈ [0, 232]
stateless body        = 4036 + 16 + 16       = 4068
compact body          = 2548 + 16 + 16       = 2580
```

A SHRINCS stateful body at `q = 141` produces
`308 + 16·142 = 2580` bytes — **identical length to the compact
body**. The verifier cannot tell them apart from length.

Three ways out, ordered by how little they disturb the current
wires:

- **D1. One-byte tag.** Prepend `0x00 / 0x01 / 0x02` to the body.
  25 B overhead on top of Option B's totals. Loses the "length
  dispatch, no framing" property SHRINCS and SHRIMPS ship today.
- **D2. Disallow the colliding q.** The signer refuses to emit a
  SHRINCS stateful body with length matching the compact body, and
  falls back to compact or stateless at `q = 141`. Costs one
  unused UXMSS leaf. Consensus-simple but the 141 constant is
  parameter-bound and would need to be re-derived on any
  parameter-set change.
- **D3. Pair length with a wire-visible marker the composite
  commits to.** E.g., commit to scheme via Option D above and
  include a 1-byte hint inside the signature tail that the
  verifier cross-checks against the composite. More wire, more
  complexity; unlikely to beat D1.

**Recommendation:** D1 (one-byte tag). The 1-byte cost is
negligible against any of the three body sizes, and it mirrors the
pre-B6 SHRIMPS layout (the tag there was redundant for two-path
dispatch but is actually needed here for three).

## Verify (Option B + D1)

```
Hybrid.verify(PKseed, HYBRID_pk, msg, sig):
    compRoot = HYBRID_pk.commit
    tag      = sig.body[0]
    body     = sig.body[1:]
    switch tag:
        case 0x00:  // stateful
            (uxsig, inner_hash) = split(body, len(body) - 16, 16)
            q            = (len(uxsig) - 292 - 0) / 16 - 1
            pk_stateful_cand = UXMSS.pkFromSig(
                PKseed, msg, q, uxsig, ADRS{layer=0, tree=0}
            )
            return H(pk_stateful_cand || inner_hash) == compRoot
        case 0x01:  // stateless
            (spsig, pk_compact, pk_stateful) =
                split(body, fallbackSP.SigSize(), 16, 16)
            pk_stateless_cand = fallbackSP.pkFromSig(
                PKseed, msg, spsig, compRoot
            )
            inner = H(pk_stateless_cand || pk_compact)
            return H(pk_stateful || inner) == compRoot
        case 0x02:  // compact
            (spsig, pk_stateless, pk_stateful) =
                split(body, compactSP.SigSize(), 16, 16)
            pk_compact_cand = compactSP.pkFromSig(
                PKseed, msg, spsig, compRoot
            )
            inner = H(pk_stateless || pk_compact_cand)
            return H(pk_stateful || inner) == compRoot
        default:
            FAIL
```

Both stateless and compact paths reuse the SHRINCS composite-root
binding trick: the signer binds `compRoot` into SPHINCS+ H_msg, the
verifier recovers the instance pk via `SPHINCS+.pkFromSig`, and the
outer H-chain binding validates the full composite.

## Building-block inventory

Everything the hybrid needs is already in hashsig:

- `SPHINCS+.PKFromSig(p, msg, sig, hmsgPK)` — stateless and compact
  path pk recovery. Added for B5.
- `xmss.UXMSSParams.PKFromSig` — stateful path pk recovery. Shipped.
- The 32-byte SHRINCS pubkey layout (`PKSeed || 16-byte composite`)
  — can be reused verbatim for the hybrid pubkey. The composite
  becomes the 3-way (or nested 2-way) hash described above.
- Two SPHINCS+ parameter sets (`fallbackSPHINCS()` and
  `compactSPHINCS()`) — both already in shrincs and shrimps
  packages, can be reused without new keygen code.

A hybrid implementation slots into a new package — candidate name
`go/hybrid/` — that pulls in `shrincs` and `shrimps` as dependencies
and wires the three keygens under one root seed (via `hd` for
sub-seed derivation). No new cryptographic primitive required.

## Open design questions

- **Composite structure.** B vs C — is the "SHRINCS pair hash" a
  natural migration target for existing SHRINCS deployments (C), or
  should the primary-device hot path carry no extra overhead (B)?
  Recommendation above is B.
- **Dispatch mechanism.** D1 tag byte vs D2 signer-side skip of the
  colliding `q`. Recommendation above is D1.
- **SHRIMPS fallback role.** The proposal uses SHRIMPS compact on
  backup devices but doesn't mention the SHRIMPS fallback path.
  Does the hybrid include it (four signing paths total) or drop it
  (three paths, stateless recovery falls through SHRINCS stateless
  only)? This note assumes three paths — the SHRIMPS fallback is
  redundant with SHRINCS stateless at this param set, so dropping it
  simplifies dispatch without losing a recovery lane.
- **State ownership.** Each of the three schemes has its own state
  file today (SHRINCS counter + roots, SHRIMPS per-device +
  per-fallback counters). Hybrid must merge them — probably one
  per primary-device instance plus per-backup-device SHRIMPS state.
  Layout is purely a hashsig-internal choice, same class as B10.
- **HD sub-seed derivation.** Hybrid root → three sub-seeds (stateful,
  stateless, compact) should go through `hd` for the same reasons
  the StatefulKeyPool does: deterministic reconstruction under the
  same root seed, unified derivation auditable in one place.

## Scope boundary

Implementing the hybrid is new code in a new package; the wire
formats above do not touch any existing SHRINCS or SHRIMPS layout.
A downstream consumer can adopt this design directly, or wait on a
Jonas follow-up that pins the commitment structure definitively.
Either way, the primitives hashsig already ships
(`SPHINCS+.PKFromSig`, `UXMSS.PKFromSig`, composite-root binding,
`hd.DeriveChild`) cover the full construction — no new cryptographic
building blocks are required.

## References

- Delving thread 2355 (Jonas Nick):
  `delvingbitcoin.org/t/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices/2355`
- Paper §B.3 (SHRINCS composite): Kudinov & Nick, IACR eprint
  2025/2203, revision 2025-12-05.
- `spec/pseudocode/shrincs.md` and `spec/pseudocode/shrimps.md` for
  the base-case wire formats this hybrid extends.
- `spec/notes/static-backup.md` for a sibling-design note on a
  different SHRINCS extension (aggregated recovery sweep).
