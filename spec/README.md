# hashsig specification

This directory collects the normative references for the hash-based
signature primitives exposed by hashsig. The source of truth for every
algorithm is the referenced paper revision (see `paper.md`); the files
here record the parameter choices and pseudocode shape the Go
implementation compiles against.

## Files

| File                         | Contents                                              |
|------------------------------|-------------------------------------------------------|
| `paper.md`                   | Paper reference and pinned revision                   |
| `parameters.md`              | Parameter tables for SHRINCS, SHRIMPS compact, SHRIMPS fallback |
| `pseudocode/wotsc.md`        | WOTS-TW (§4) and WOTS+C (§5) pseudocode               |
| `pseudocode/xmss.md`         | Balanced XMSS (§7) and unbalanced XMSS (§B.3)         |
| `pseudocode/pors.md`         | PORS+FP (§10) few-time signature                      |
| `pseudocode/octopus.md`      | Octopus authentication-set algorithm (§C)             |
| `pseudocode/sphincs.md`      | SPHINCS+ (W+C P+FP) hypertree (§11)                   |
| `pseudocode/shrincs.md`      | SHRINCS single-device wrapper (§B.3)                  |
| `pseudocode/shrimps.md`      | SHRIMPS multi-device wrapper                          |

## UNAUDITED

The primitives this spec describes are UNAUDITED research-grade
cryptography. See each package's `doc.go` for the full banner. Do not
use this code to secure real funds or production systems. Misuse of
stateful hash-based signatures (e.g. state reuse across devices) is
catastrophic and silent.

## Conformance

`test-vectors/` under the repo root holds deterministic KATs that pin
byte-exact outputs for every primitive. Any language implementation
that passes those vectors is conformant at the wire-format level; any
disagreement is a bug.
