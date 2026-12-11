# hashsig specification

hashsig implements SHRINCS as specified by the SHRINCS BIP draft. That
document is the specification; the files here are background material.

## The BIP

The BIP repository, <https://github.com/SHRINCS/shrincs-bip>, is a git
submodule at `third_party/shrincs-bip`, pinned to one commit:

| File (under `third_party/shrincs-bip/`) | Contents                                       |
|-----------------------------------------|------------------------------------------------|
| `SHRINCS.md`                            | SHRINCS BIP draft v0.2.0                       |
| `docs/state.md`                         | The BIP's state-management guide               |
| `img/`                                  | Figures referenced by the BIP                  |
| `impl/shrincs.py`                       | Reference implementation; generates our vectors |
| `tools/gen_test_vectors.py`, `vectors/` | The BIP's own vectors (generator and fingerprints) |

The BIP text, state guide, figures and reference implementation are
licensed CC0-1.0 OR MIT by their authors. The draft is proposed as
[bitcoin/bips#2407](https://github.com/bitcoin/bips/pull/2407).

## Files

| File                                                              | Contents                          |
|-------------------------------------------------------------------|-----------------------------------|
| `paper.md`, `2025-2203.pdf`, `eprint-2025-2203-kudinov-nick.txt`  | Background paper (Kudinov & Nick) |

## Updating to a new BIP revision

1. Move the submodule: `git -C third_party/shrincs-bip fetch` and
   `git -C third_party/shrincs-bip checkout <commit>`, then stage
   `third_party/shrincs-bip`.
2. Run `make vectors` and review the vector diff: it is a wire-format
   change.
3. Run `make official-vectors`; a new upstream vector file needs a handler
   in `go/shrincs/official_test.go` and `cpp/tests/official_test.cpp`.
4. Bring the Go and C++ implementations in line until `make check` passes.

## UNAUDITED

The code this spec describes is UNAUDITED research-grade cryptography. See
each package's `doc.go` for the full banner. Do not use this code to secure
real funds or production systems. Misuse of stateful hash-based signatures
(e.g. state reuse across devices) is catastrophic and silent.
