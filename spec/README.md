# hashsig specification

hashsig implements SHRINCS as specified by the SHRINCS BIP draft. That
document is the specification; the files here are reference material.

## Files

| File                                        | Contents                                                       |
|---------------------------------------------|----------------------------------------------------------------|
| `bip-shrincs/bip-XXXX.md`                   | SHRINCS BIP draft v0.2.0 (bitcoin/bips#2407, head `7bfbd444c4dd`) |
| `bip-shrincs/bip-XXXX/docs/state.md`        | The BIP's state-management guide                               |
| `bip-shrincs/bip-XXXX/img/`                 | Figures referenced by the BIP                                  |
| `paper.md`, `2025-2203.pdf`, `eprint-2025-2203-kudinov-nick.txt` | Background paper (Kudinov & Nick) |

The BIP's reference implementation, `shrincs.py`, is vendored unmodified at
`test-vectors/reference/shrincs.py`, where it generates the test vectors.

The BIP text, state guide, figures and reference implementation are
licensed CC0-1.0 OR MIT by their authors.

## Updating to a new BIP revision

1. Replace the files under `bip-shrincs/` and `test-vectors/reference/shrincs.py`
   with the new revision, and update the revision noted above and in
   `test-vectors/gen/gen_vectors.py`.
2. Run `make vectors` and review the vector diff: it is a wire-format change.
3. Bring the Go and C++ implementations in line until `make check` passes.

## UNAUDITED

The code this spec describes is UNAUDITED research-grade cryptography. See
each package's `doc.go` for the full banner. Do not use this code to secure
real funds or production systems. Misuse of stateful hash-based signatures
(e.g. state reuse across devices) is catastrophic and silent.
