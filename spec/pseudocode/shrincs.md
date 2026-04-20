# SHRINCS (§B.3)

Single-device stateful unbalanced-XMSS primary path plus stateless
SPHINCS+ (W+C P+FP) fallback. The public key commits to both roots;
the signer picks the primary path while its state budget lasts and
falls back to stateless signatures after it runs out.

## Key types (API-level state safety)

`StatefulKey` and `RestoredKey` are distinct Go types. Only
`StatefulKey` exposes a Sign entrypoint that reaches the UXMSS path.
`RestoredKey` — the value returned after mnemonic-based recovery —
exposes only the stateless-fallback path. This is **compile-enforced,
not a runtime check**; there is no way for a caller to sign via the
stateful path with a restored key.

This is stricter than the paper's `state ≠ LOST` predicate and
intentionally so: misuse of stateful hash-based signatures is
catastrophic and silent, so we raise the bar above the paper's
runtime discipline.

## Public key

```
SHRINCS_pk = PK.seed (16 B) || H(pk_stateful || pk_stateless) (16 B)   # 32 B
```

with

```
pk_stateful  = UXMSS.genPK(PKseed, SKseed_stateful,  ADRS{layer=0, tree=0})
pk_stateless = SPHINCS+.genPK(PKseed, SKseed_stateless)                    # via fallback params
```

## Sign (stateful primary)

```
SHRINCS.sign_stateful(key, msg):
    q = key.counter
    if q >= q_s or statefulBodyLen(q) >= statelessBodyLen():
        return sign_stateless(key, msg)                 # budget or min-rule fallback
    key.counter = q + 1
    key.persist(state)
    wsig_uxmss = UXMSS.sign(PKseed, SKseed_stateful, msg, q,
                            ADRS{layer=0, tree=0})      # WOTS+C leaf
    return wsig_uxmss || pk_stateless                   # stateful body + sibling pk
```

## Sign (stateless fallback)

```
SHRINCS.sign_stateless(key, msg):
    sp       = fallbackSPHINCSParams()
    compRoot = SHRINCS_pk.commit                        # H(pk_stateful || pk_stateless)
    sig      = SPHINCS+.sign(PKseed, SKseed_stateless, SKprf, opt, msg, compRoot)
    return sig || pk_stateful                           # stateless body + sibling pk
```

The signer passes the SHRINCS composite root as the SPHINCS+ PK.root
input to H_msg — paper §B.3 / Blockstream SHRINCS Simplicity verifier
pattern. The SPHINCS+ hypertree still has pk_stateless at its top;
the composite root just domain-separates the H_msg binding so the
verifier can recover pk_stateless via `SPHINCS+.pkFromSig` without it
on the wire.

## Verify

The verifier discriminates the two paths by body length alone:

```
SHRINCS.verify(PKseed, SHRINCS_pk, msg, sig):
    compRoot      = SHRINCS_pk.commit
    stateless_len = SPHINCS+.SigSize() + 16             # body + one 16-byte sibling pk
    if len(sig) == stateless_len:
        (body, pk_sibling) = split(sig, SPHINCS+.SigSize(), 16)
        pk_cand = SPHINCS+.pkFromSig(PKseed, msg, body, compRoot)   # paper §B.3 recover
        return H(pk_sibling || pk_cand)[:16] == compRoot
    else:
        (body, pk_sibling) = split(sig, len(sig) - 16, 16)
        q  = (len(body) - 292 - 16) / 16 - 1            # derive from auth-path length
        pk_candidate = UXMSS.pkFromSig(PKseed, msg, q, body, ADRS{layer=0, tree=0})
        return H(pk_candidate || pk_sibling)[:16] == compRoot
```

The stateless wire carries one sibling pk (16 B overhead) — paper
§B.3 literal. The verifier recovers `pk_stateless` via
`SPHINCS+.pkFromSig` bound to the composite root and confirms the
combined binding; `SPHINCS+.pkFromSig` returns the hypertree top root
(candidate `pk_stateless`) without comparing against an input pk.

The `q` derivation relies on the UXMSS geometry: a stateful body has
size `292 + authPathLen(q) · 16 + 16`; solving for `q` gives the leaf
index the signer used. The ADRS `layer=0, tree=0` is fixed so no
per-key tree geometry is encoded on the wire.

## TreeHeight choice (UXMSS leaf count)

Paper §B.3 describes the unbalanced-XMSS caterpillar layout but leaves
the tree height `N` (and therefore leaf count `2^N`) to the
implementer. hashsig fixes `TreeHeight = 8` → `NumLeaves = 256` from
the paper's own min-rule — the signer falls back to stateless whenever
the stateful body would not be strictly smaller than the stateless
body, so every leaf above the crossover is automatically unused.

Min-rule arithmetic at the shipped fallback SPHINCS+ parameters
(`fallbackSPHINCS.SigSize() = 4036`, WOTS+C sig = 292, auth node = 16,
sibling pk = 16):

```
stateless body   = 4036 + 16              = 4052 B
stateful body(q) = 292 + 16·(q+1) + 16    = 308 + 16·(q+1)

stateful < stateless
  308 + 16·(q+1) < 4052
  16·(q+1)       < 3744
  q + 1          < 234
  q              ≤ 232
```

The largest `q` for which the stateful path is strictly smaller is
`232`, so the tree must supply at least 233 leaves. The smallest
power-of-two satisfying that bound is `256 = 2^8`, giving
`TreeHeight = 8`. Picking a larger tree (e.g. `2^10 = 1024`) is
consistent with the references too, but leaves `> 800` unreachable
slots above the min-rule crossover — the caller-visible `NumSlots()`
would overstate the usable stateful budget.

**Port contract.** A cross-language SHRINCS implementation MUST use
`TreeHeight = 8` with this parameter set, because verifiers
reconstruct the UXMSS ADRS from the tree geometry rather than read it
off the wire. Any other value domain-separates the pubkey derivation
and breaks cross-implementation verification. Implementations that
want to ship a different fallback SPHINCS+ tuple need to re-run the
min-rule arithmetic and publish the resulting `TreeHeight` as part of
their parameter-set specification.

## State file layout

```
[8 B q BE]                   next leaf index to use
[16 B stateful_root]         cached UXMSS root for fast load
[16 B stateless_root]        cached SPHINCS+ root for fast load
```

Total 40 bytes. The wire-layer state integrity (CRC, corruption
detection) is handled by the `state` package, not by the SHRINCS
wrapper itself.

## Parameters

See `spec/parameters.md` for the concrete `(n, m, w, z, S, rBits, q_s)`
tuples the primary path uses and the `(H, D, k, a, m_max)` tuple the
fallback uses.
