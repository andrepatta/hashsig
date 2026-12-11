// Package slhdsa is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package slhdsa implements SLH-DSA with the non-standard SHRINCS
// parameter set (n = 16, lg_w = 4, d = 5, h' = 9, a = 13, k = 10;
// SHA-256), as specified in the SHRINCS BIP sections "Hypertree Signing"
// and "SLH-DSA" (SLH-DSA Algorithms 12, 13, 22 and 24). Sign takes the
// optional randomness from its caller.
package slhdsa
