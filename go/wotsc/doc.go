// Package wotsc is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package wotsc implements WOTS+C, the constant-sum Winternitz one-time
// signature used on the stateful (FXMSS) path of SHRINCS, as specified in
// the SHRINCS BIP section "WOTS+C". A signature carries the 16-bit
// grinding counter whose H_grind output maps to WOTS_C_CONSTANT_SUM.
package wotsc
