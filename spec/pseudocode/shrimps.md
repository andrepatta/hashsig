# SHRIMPS

A single public key binds two SPHINCS+ (W+C P+FP) instances sharing
one PK.seed:

- **Compact** — `q_s = 2^10` SPHINCS+ with small hypertree, tuned
  for day-to-day signing throughput.
- **Fallback** — `q_s = 2^40` SPHINCS+ at paper Table 1 params, used
  after the compact budget is exhausted.

See `spec/parameters.md` for the concrete parameter sets. Both
sub-instances are cryptographically stateless (pure SPHINCS+);
on-disk counters are wallet-layer accounting that drives rotation
triggers, not crypto state.

## Device identity

`NewKey(seed, deviceID, ...)` registers the `(seed, sha256(deviceID))`
pair in an in-process map. Duplicate concurrent construction for the
same pair returns `ErrDeviceInUse`; `Close` releases the slot so the
same device can be re-opened. Cross-process uniqueness is not
guaranteed by the in-memory map — the `StateIO` backend (keystore,
DB, HSM) is the caller's opportunity to enforce uniqueness at the
storage layer.

## Public key

```
SHRIMPS_pk = PK.seed (16 B) || H(pk_compact || pk_fallback) (16 B)   # 32 B
```

with

```
pk_compact  = compactSPHINCS.genPK(PKseed, SKseed_compact)
pk_fallback = fallbackSPHINCS.genPK(PKseed, SKseed_fallback)
```

The composite root `H(pk_compact || pk_fallback)[:16]` is what the
signer binds into H_msg (see Sign/Verify below).

## Sign

```
SHRIMPS.sign(key, msg):
    compRoot = SHRIMPS_pk.commit                      # H(pk_compact || pk_fallback)
    if key.compactCounter < compactBudget:
        key.compactCounter += 1
        key.persist(state)
        spsig = compactSPHINCS.sign(PKseed, SKseed_compact,
                                    SKprf_compact, opt, msg, compRoot)
        return spsig || pk_fallback                   # compact body + sibling (16 B overhead)
    else if key.fallbackCounter < fallbackBudget:
        key.fallbackCounter += 1
        key.persist(state)
        spsig = fallbackSPHINCS.sign(PKseed, SKseed_fallback,
                                     SKprf_fallback, opt, msg, compRoot)
        return spsig || pk_compact                    # fallback body + sibling (16 B overhead)
    else:
        FAIL ErrCounterExhausted
```

Both paths bind the SHRIMPS composite root into SPHINCS+ `H_msg`
(same technique as SHRINCS §B.3 / the Blockstream Simplicity
verifier). The SPHINCS+ hypertree still has its instance root
(`pk_compact` or `pk_fallback`) at the top; the composite binding
lets the verifier recover the active pk via `SPHINCS+.pkFromSig`
without needing it on the wire.

## Wire layout

Delving thread 2355 literal: "a SPHINCS+ signature from the selected
instance plus the sibling instance's public key, 16 bytes overhead".

```
compact body:  [compact SPHINCS+ sig][16 B pk_fallback_sibling]
fallback body: [fallback SPHINCS+ sig][16 B pk_compact_sibling]
```

No tag byte, no wire counter. The two body sizes are disjoint at
every shipped parameter pair (paper: 2564 vs 4052 bytes; demo params
are also disjoint), so `len(body)` dispatches between them.

## Verify

```
SHRIMPS.verify(SHRIMPS_pk, msg, sig):
    compRoot     = SHRIMPS_pk.commit
    compactLen   = compactSPHINCS.SigSize() + 16
    fallbackLen  = fallbackSPHINCS.SigSize() + 16
    match len(sig.body):
        case compactLen:
            (spsig, sibling) = split(sig.body, compactSPHINCS.SigSize(), 16)
            cand = compactSPHINCS.pkFromSig(PKseed, msg, spsig, compRoot)
            return H(cand || sibling)[:16] == compRoot
        case fallbackLen:
            (spsig, sibling) = split(sig.body, fallbackSPHINCS.SigSize(), 16)
            cand = fallbackSPHINCS.pkFromSig(PKseed, msg, spsig, compRoot)
            return H(sibling || cand)[:16] == compRoot
        default:
            FAIL
```

Pair ordering inside the combined-root hash preserves `(pk_compact,
pk_fallback)`: the compact path recovers `pk_compact` (so `cand ||
sibling`); the fallback path recovers `pk_fallback` (so `sibling ||
cand`).

## Outer Sig struct (transport)

```
Sig {
    UsesFallback:   bool      // caller-visible; NOT on the wire
    DeviceCounter:  uint64    // caller-visible accounting; NOT on the wire
    Body:           []byte    // [spsig || pk_sibling]
}
```

`SerializeSig` frames `Body` alongside the two accounting fields for
transport (e.g. between signer and verifier processes), but only
`Body` feeds verification. `UsesFallback` and `DeviceCounter` are
wallet-layer metadata.

## State file layout

```
[8 B device_counter BE]          compact-instance sig count
[8 B fallback_counter BE]        fallback-instance sig count
[16 B combined_root_cached]      cached H(pk_compact||pk_fallback) — detects seed mismatch
```

Total 32 bytes. `StateIO` is the caller's hook to persist this body
over any storage backend; the `state` package adds a CRC32 trailer
and atomic-write semantics on top.
