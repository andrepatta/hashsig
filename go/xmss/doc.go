// Package xmss is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package xmss implements the XMSS trees of the SLH-DSA hypertree, as
// specified in the SHRINCS BIP section "XMSS (stateless)" (SLH-DSA
// Algorithms 9-11).
package xmss
