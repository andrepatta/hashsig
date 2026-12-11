// Package hashsig is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// This module implements SHRINCS as specified by the SHRINCS BIP draft
// (bitcoin/bips#2407, version 0.2.0). The module root exposes no API.
// Import the sub-packages directly:
//
//	github.com/andrepatta/hashsig/go/shrincs  // SHRINCS keys, signing, verification
//	github.com/andrepatta/hashsig/go/slhdsa   // SLH-DSA (stateless component)
//	github.com/andrepatta/hashsig/go/fors     // FORS
//	github.com/andrepatta/hashsig/go/xmss     // XMSS layers of the hypertree
//	github.com/andrepatta/hashsig/go/wotstw   // WOTS-TW
//	github.com/andrepatta/hashsig/go/fxmss    // flexible XMSS (stateful component)
//	github.com/andrepatta/hashsig/go/wotsc    // WOTS+C
//	github.com/andrepatta/hashsig/go/state    // state storage interface
package hashsig
