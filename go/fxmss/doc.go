// Package fxmss is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package fxmss implements FXMSS, the flexible XMSS tree of WOTS+C leaves
// on the stateful path of SHRINCS, as specified in the SHRINCS BIP section
// "FXMSS". The root sits at height FXMSS_HEIGHT; a tree is either
// unbalanced (UXMSS, leaves along the right of a left spine) or balanced
// (BXMSS) to a chosen depth. Verification does not depend on the shape.
package fxmss
