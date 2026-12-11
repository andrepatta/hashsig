// Package wotstw is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package wotstw implements WOTS-TW, the Winternitz one-time signature
// with checksum used on the stateless (SLH-DSA) path of SHRINCS, as
// specified in the SHRINCS BIP section "WOTS-TW" (SLH-DSA Algorithms 5-8).
package wotstw
