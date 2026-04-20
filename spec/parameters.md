# Parameter sets

All parameter sets target NIST L1 security (128-bit classical, 64-bit
quantum) with a SHA-256 tweakable hash family and 16-byte output. The
three deployments below cover the headline constructions in the paper:

- **SHRINCS** — single-device stateful unbalanced XMSS + stateless
  SPHINCS+ fallback (paper §B.3).
- **SHRIMPS compact** — multi-device stateful XMSS-of-SPHINCS+ with a
  low per-device budget, optimized for the common case.
- **SHRIMPS fallback** — higher-budget stateless SPHINCS+ used when the
  device's compact budget is exhausted.

## Shared constants

| Symbol  | Value | Meaning                                           |
|---------|-------|---------------------------------------------------|
| `n`     | 16    | Hash output size in bytes                         |
| `logW`  | 4     | Winternitz exponent for compact params            |
| Hash    | SHA-256 | Tweakable hash family                           |
| `Hmsg`  | SHA-512 | Outer message hash, 64-byte digest              |

## SHRINCS (single-device)

SHRINCS signs up to `q_s = 2^10` messages per key via the stateful
unbalanced-XMSS primary path, then falls back to a stateless SPHINCS+
signature. The public key is 32 bytes: `PK.seed` plus a 16-byte
commitment binding the stateful and fallback roots.

### Stateful primary (unbalanced XMSS + WOTS+C leaves)

| Symbol  | Value | Meaning                                  |
|---------|-------|------------------------------------------|
| `n`     | 16    | Hash output in bytes                     |
| `m`     | 9     | OTS message length in bytes              |
| `w`     | 16    | Winternitz base                          |
| `z`     | 0     | Zero-chain reduction                     |
| `S`     | 135   | WOTS+C target digit sum                  |
| `ℓ`     | 18    | Chains signed per WOTS+C instance        |
| `rBits` | 32    | WOTS+C grinding counter width            |
| `q_s`   | 2^10  | Stateful signature budget                |

WOTS+C signature body: `ℓ · n + rBits/8 = 18 · 16 + 4 = 292 bytes`.

### Stateless fallback (SPHINCS+ W+C P+FP)

Paper-canonical fallback parameters (see SHRIMPS fallback row below).

## SHRIMPS compact

SHRIMPS compact is a SPHINCS+ (W+C P+FP) instance tuned for high
signing throughput at moderate signature size. It uses the same
building blocks as SPHINCS+ but at a lower hypertree layer count and
larger PORS tree, trading verification work for a tight compact
budget.

The concrete tuple below is the Jonas-highlighted compact row from
Delving thread 2355 (`delvingbitcoin.org/t/2355`) at `q_s = 2^10`; it
is NOT a row in the paper's Table 1. The fallback row (next section)
IS a paper Table 1 row (bold W+C P+FP, `q_s = 2^40`).

| Symbol          | Value     | Meaning                                  |
|-----------------|-----------|------------------------------------------|
| `q_s`           | 2^10      | Per-device compact signature budget      |
| `h`             | 12        | Total hypertree height                   |
| `d`             | 1         | Hypertree layer count                    |
| `w`             | 16        | WOTS+C Winternitz base                   |
| `ℓ`             | 32        | WOTS+C chain count                       |
| `S`             | 240       | WOTS+C target digit sum                  |
| `k`             | 8         | PORS+FP indices                          |
| `a`             | 17        | log₂(leaves-per-PORS-index)              |
| `t`             | 1 048 576 | PORS+FP total leaves = `k · 2^a`         |
| `m_max`         | 105       | Octopus auth-set upper bound             |
| sig size        | 2548 B    | per costs.sage (byte-exact)              |
| security bits   | 128       | L1 target                                |
| sign comps      | 6 797 002 | Expected tweakable-hash calls per sign   |
| verify comps    | 494       | Expected tweakable-hash calls per verify |

## SHRIMPS fallback

SHRIMPS fallback lifts the per-device budget to `q_s = 2^40` via a
larger hypertree and wider Winternitz base. It is used when the
compact budget is exhausted or the caller has opted into the stateless
path for maintenance reasons.

| Symbol          | Value     | Meaning                                  |
|-----------------|-----------|------------------------------------------|
| `q_s`           | 2^40      | Per-device stateless budget              |
| `h`             | 40        | Total hypertree height                   |
| `d`             | 5         | Hypertree layer count                    |
| `w`             | 256       | WOTS+C Winternitz base                   |
| `ℓ`             | 16        | WOTS+C chain count                       |
| `S`             | 2040      | WOTS+C target digit sum                  |
| `k`             | 11        | PORS+FP indices                          |
| `a`             | 14        | log₂(leaves-per-PORS-index)              |
| `t`             | 180 224   | PORS+FP total leaves                     |
| `m_max`         | 118       | Octopus auth-set upper bound             |
| sig size        | 4036 B    | per costs.sage (byte-exact)              |
| security bits   | 128       | L1 target                                |
| sign comps      | 6 419 013 | Expected tweakable-hash calls per sign   |
| verify comps    | 10 559    | Expected tweakable-hash calls per verify |

## Notes

- The SPHINCS+ randomness `R` is 2·n = 32 bytes at L1 (paper §11 /
  costs.sage `randomness_size = 32`). `R` is the only randomness on
  the wire: paper §11 puts the grinding counter inside `PRFmsg`, so
  the counter never appears in the signature body.
- Reported sig sizes match the `compute_size` oracle byte-exact —
  `TestKATPaperSigSizes` asserts `SPHINCSParams.SigSize()` equals the
  paper value with no additive correction.
