# Test vectors

Cross-language conformance fixtures for the hashsig primitives. Each JSON
file names the primitive and holds deterministic known-answer tests (KATs):
inputs, seeds, and expected public keys, signatures, roots, or auxiliary
intermediate values.

These files are the single source of truth for bit-identical behavior across
language implementations. A change to any committed vector is a wire-format
change and must be reviewed as such.

## Files

| File              | Contents                                                        |
|-------------------|-----------------------------------------------------------------|
| `constants.json`  | Parameters, derived constants, ADRS type values                 |
| `hash.json`       | `base_2b`, ADRS layouts, tweakable hashes, PRFs, HMAC, message digests |
| `wotstw.json`     | WOTS-TW (stateless path)                                        |
| `wotsc.json`      | WOTS+C (stateful path)                                          |
| `xmss.json`       | XMSS layers of the SLH-DSA hypertree                            |
| `fxmss.json`      | Flexible XMSS (UXMSS and BXMSS)                                 |
| `fors.json`       | FORS                                                            |
| `slhdsa.json`     | SLH-DSA with the SHRINCS parameter set                          |
| `shrincs.json`    | SHRINCS key generation, leaf selection, signing, verification   |

## Provenance

Every expected value is computed by `impl/shrincs.py`, the reference
implementation that accompanies the SHRINCS BIP draft (v0.2.0), in the
BIP repository at `third_party/shrincs-bip` (a git submodule; each file's
`source` field names its commit). The generator `gen/gen_vectors.py` only
chooses inputs (derived from fixed labels with SHA-256) and records the
reference implementation's outputs, including its verdicts on tampered
signatures. Implementations under test never produce vectors.

## The BIP's own vectors

The BIP repository publishes its own vectors as SHA-256 fingerprints
(`third_party/shrincs-bip/vectors/<name>.csv.fp`) and a generator for the
CSV files (`tools/gen_test_vectors.py`). `make official-vectors` runs
`gen/gen_official.py`, which runs that generator unmodified into
`official/vectors/` (not tracked by git) and fails unless every file
matches its upstream fingerprint. The Go test
(`go/shrincs/official_test.go`) and the C++ test
(`cpp/tests/official_test.cpp`) check the fingerprint again, then every
row: key generation, signing and verification of valid signatures, and
rejection of invalid ones. A vector file the BIP adds fails both tests
until they handle it.

## Schema

Every file carries:

```
{
  "primitive": "<name>",
  "description": "<prose>",
  "source": "<reference implementation revision>",
  "cases": [ { "name": "...", "kind": "...", ... }, ... ]
}
```

`constants.json` cases are `{ "name", "value" }` pairs. Every other case
has a `name` (unique within the file), a `kind` (discriminator), and
kind-specific fields named after the BIP's function arguments. Byte
strings are lowercase hex without a `0x` prefix; `null` stands for the
BIP's `None` (no state counter, deterministic signing, rejected input).
Error results carry the BIP error name (`InvalidFxmssStructure`,
`ContextTooLong`, `WotsCGrindExhausted`).

## Regeneration

Run `make vectors` at the repo root (requires `python3`) to regenerate
every file. The generator is deterministic; CI regenerates the vectors and
fails on any difference. `make check` runs the Go and C++ tests against
the committed vectors and the BIP's own.

Never edit a vector to make a failing implementation pass: the reference
implementation is the specification.
