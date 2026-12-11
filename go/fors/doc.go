// Package fors is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package fors implements FORS, the few-time signature of the SLH-DSA
// path, as specified in the SHRINCS BIP section "FORS" (SLH-DSA Algorithms
// 14-17). Node indexes are forest-wide.
package fors
