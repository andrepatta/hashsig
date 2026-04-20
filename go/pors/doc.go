// Package pors is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package pors implements PORS+FP (§10) — "PRNG to Obtain a Random
// Subset with Forced Pruning" — the few-time signature scheme from
// Kudinov & Nick, "Hash-based Signature Schemes for Bitcoin" (IACR
// eprint 2025/2203, Revision 2025-12-05). PORS+FP replaces FORS at
// the bottom of the SPHINCS+ W+C P+FP hypertree with a single Merkle
// tree of t = K·2^ALog2 leaves; a signature reveals k secrets and an
// Octopus-compressed authentication set sized ≤ MMax.
//
// The package also exposes Algorithm 1 (HashToSubset) and the PORS+FP
// tree constructors used both standalone and embedded in SPHINCS+.
// Octopus itself lives in the sibling octopus package.
package pors
