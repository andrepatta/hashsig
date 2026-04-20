# Paper reference

The hashsig primitives implement the construction described in:

> **Hash-based Signature Schemes for Bitcoin**
> Aleksei Kudinov and Jonas Nick
> IACR ePrint 2025/2203
> Revision: **2025-12-05**

Paper landing page (IACR ePrint): <https://eprint.iacr.org/2025/2203>

## Pinned revision

The implementation is frozen against the **2025-12-05** revision of
the paper. Later revisions may alter parameter choices, domain
separation constants, or wire layouts. A revision bump is a breaking
change and must be accompanied by:

- a regenerated `test-vectors/*.json` reflecting the new canonical
  bytes,
- a review of every `doc.go` paper-section reference, and
- a semver major-version bump of the Go module.

## Related material

- **SHRINCS announcement (Blockstream):**
  <https://blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/>
- **SHRIMPS technical discussion (Delving Bitcoin):**
  <https://delvingbitcoin.org/t/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices/2355>
- **SHRINCS verifier in Simplicity (Blockstream Research):**
  <https://github.com/BlockstreamResearch/shrincs-simplicity-verifier>
  — a cross-implementation reference for SHRINCS verification. A Go↔
  Simplicity disagreement on any committed vector is a bug on one side
  or the other and must be root-caused before either is considered
  conformant.

## Scope limits

The paper covers SHRINCS, SHRIMPS, and the building blocks WOTS+C, XMSS
(balanced and unbalanced), PORS+FP, Octopus, and SPHINCS+ (W+C P+FP).
The Bitcoin-layer concerns the paper touches on — script integration,
transaction hashing, address formats — are not part of this library.
Downstream consumers wire the primitives into their own signature
policy layer.
