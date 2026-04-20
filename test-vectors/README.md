# Test vectors

Cross-language conformance fixtures for the hashsig primitives. Each JSON
file names the primitive and holds deterministic known-answer tests (KATs):
inputs, seeds, and expected public keys, signatures, roots, or auxiliary
intermediate values.

These files are the single source of truth for bit-identical behavior across
language implementations. A change to any committed vector is a wire-format
change and must be reviewed as such.

## Files

| File              | Primitive                                         |
|-------------------|---------------------------------------------------|
| `hash.json`       | SHA-256 tweakable hash family, ADRS layout        |
| `wotsc.json`      | WOTS-TW and WOTS+C one-time signatures            |
| `xmss.json`       | Balanced and unbalanced XMSS                      |
| `pors.json`       | PORS+FP few-time signature + HashToSubset         |
| `octopus.json`    | Octopus authentication-set algorithm              |
| `sphincs.json`    | SPHINCS+ paper oracle + paper-param roundtrips    |
| `hd.json`         | Hardened-only hierarchical key derivation         |
| `shrincs.json`    | SHRINCS single-device wrapper (stateful + fallback) |
| `shrimps.json`    | SHRIMPS multi-device wrapper                      |

## Schema

Every file carries:

```
{
  "primitive": "<name>",
  "description": "<prose>",
  "n_bytes": 16,
  "cases": [ { "name": "...", "kind": "...", ... }, ... ]
}
```

Each `case` has a `name` (unique within the file), a `kind` (discriminator),
and kind-specific fields. Byte-valued inputs and outputs are encoded as
lowercase hex strings without a `0x` prefix.

## Regeneration

Run `make vectors` at the repo root to regenerate every file from the Go
reference implementation. `make check` re-runs the Go test suite against
the committed vectors and fails if any output drifts.

A failing `make check` after `make vectors` signals non-determinism in the
implementation and must be investigated, not papered over.
