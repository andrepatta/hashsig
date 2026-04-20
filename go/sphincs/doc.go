// Package sphincs is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package sphincs implements the SPHINCS+ (W+C P+FP) hypertree
// signature scheme (§8 + §11) from Kudinov & Nick, "Hash-based
// Signature Schemes for Bitcoin" (IACR eprint 2025/2203, Revision
// 2025-12-05):
//
//   - XMSS^MT (HTParams) — a stack of D balanced XMSS layers.
//   - SPHINCS+ (SPHINCSParams) — HT + bottom-layer PORS+FP few-time
//     signature + outer PRFmsg-derived randomness.
//
// Signatures are stateless: R = PRFmsg(SK.prf, opt, m), τ is extracted
// from Hmsg(R, PK, m), and PORS+FP does its own internal grinding to
// fit the Octopus auth set within MMax. Verification re-derives R from
// the first 2N bytes of the signature.
package sphincs
