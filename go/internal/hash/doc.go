// Package hash is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package hash holds the building blocks shared by every SHRINCS
// component, as specified by the SHRINCS BIP: the parameter set and
// derived constants, the 22-byte ADRS encoding, the SHA-256 tweakable
// hash functions (F, H, T_sl, T_sf, T_k, H_grind), PRF, the message PRFs
// (PRF_msg_sl, PRF_msg_sf, both HMAC-SHA256), the message digests
// (H_msg_sl, H_msg_sf) and base_2b.
package hash
