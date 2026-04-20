// Package hashsig is UNAUDITED research-grade cryptography.
//
// This module implements the hash-based post-quantum signature schemes
// in Kudinov & Nick, "Hash-based Signature Schemes for Bitcoin" (IACR
// eprint 2025/2203, Revision 2025-12-05). It has not undergone formal
// security review. Do not use it to secure real funds or production
// systems. Misuse of stateful hash-based signatures (e.g. state reuse
// across devices) is catastrophic and silent.
//
// The module root exposes no API. Import the primitive and composite
// sub-packages directly:
//
//	github.com/andrepatta/hashsig/go/wotsc    // WOTS+C
//	github.com/andrepatta/hashsig/go/xmss     // XMSS (balanced + unbalanced)
//	github.com/andrepatta/hashsig/go/pors     // PORS / PORS+FP
//	github.com/andrepatta/hashsig/go/octopus  // batched auth paths
//	github.com/andrepatta/hashsig/go/sphincs  // SPHINCS+ hypertree
//	github.com/andrepatta/hashsig/go/shrincs  // single-device composite
//	github.com/andrepatta/hashsig/go/shrimps  // multi-device composite
package hashsig
