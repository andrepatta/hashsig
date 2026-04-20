// Package xmss is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package xmss implements the XMSS Merkle-tree signature scheme (§7)
// plus the caterpillar-shaped unbalanced XMSS variant (§B.3) used as
// the stateful branch of SHRINCS. Both are from Kudinov & Nick,
// "Hash-based Signature Schemes for Bitcoin" (IACR eprint 2025/2203,
// Revision 2025-12-05).
//
// Balanced XMSS (XMSSParams) has 2^Height leaves; each leaf is a
// compressed WOTS-TW or WOTS+C public key. Dispatch between the two
// OTS flavors is controlled by the RBits field of the underlying
// WOTSParams. At Height ≤ 16 keygen/sign cost is O(2^Height) tweakable
// hash evaluations, parallelized over leaves.
//
// Unbalanced XMSS (UXMSSParams) is strictly right-heavy: leaf q lives
// at depth q+1 (except for the deepest pair which share depth N-1),
// keeping early-leaf signatures small. This flavor requires WOTS+C
// leaves.
package xmss
