// Package wotsc is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package wotsc implements WOTS-TW (§4) and WOTS+C (§5) — the
// tweakable-hash Winternitz one-time signature schemes defined in
// Kudinov & Nick, "Hash-based Signature Schemes for Bitcoin" (IACR
// eprint 2025/2203, Revision 2025-12-05). Both act as XMSS / SPHINCS+
// leaves; WOTS+C replaces WOTS-TW's explicit checksum chains with a
// trial-counter that forces the message digest to satisfy a (sum = S,
// last z digits = 0) predicate, saving z chain tops at the cost of
// per-signature grinding.
//
// Parameters at L1 (SHRINCS OTS): n = 16, m = 9, w = 16, z = 0,
// ℓ = 18, S = 135, rBits = 32 — signature size 18·16 + 4 = 292 bytes.
//
// Parameters at L1 (SHRIMPS compact): n = 16, m = 16, w = 16, z = 0,
// ℓ = 32, rBits = 32 — signature size 32·16 + 4 = 516 bytes.
package wotsc
