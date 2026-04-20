// Package hash is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package hash provides the SHA-256 / SHA-512 tweakable-hash family
// (F, H, T_l, PRF, PRFmsg, Hmsg) and the ADRS address structure from
// Kudinov & Nick, "Hash-based Signature Schemes for Bitcoin" (IACR
// eprint 2025/2203, Revision 2025-12-05). This is the only package in
// the module that imports crypto/sha256 and crypto/sha512; downstream
// primitives (WOTS+C, XMSS, PORS+FP, SPHINCS+) compose against this
// tweakable-hash interface.
//
// Parameters at L1: N = 16 bytes (hash output size), PKSeed is a
// 16-byte public parameter carried by Params. The ADRS compressed
// form (Bytes()) is 22 bytes per the SPHINCS+ SHA-256 instantiation.
package hash
