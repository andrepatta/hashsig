// Package hd is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package hd implements hardened-only hierarchical key derivation for
// hashsig, modeled on BIP32 (§5.1.2) with the non-hardened path
// removed. Paper §14 Fig 15 describes hardened-only derivation
// schematically — `child_seed = PRF(parent_seed, chain_code, index)` —
// and rules out non-hardened derivation as structurally incompatible
// with hash-based signatures (no algebraic group operation on public
// keys).
//
// Concrete construction:
//
//	I              = HMAC-SHA512(chain_code, parent_seed || uint32_BE(index))
//	child_seed     = I[:32]
//	child_chain    = I[32:]
//
// The 32 / 32 split mirrors BIP32's extended-key width. Every index
// is implicitly hardened — there is no high-bit flag — because
// non-hardened derivation is simply not offered.
//
// A root seed is bootstrapped into a master (seed, chain code) pair
// via DeriveMaster, which binds the HMAC under a hashsig-specific
// label so hashsig HD output cannot collide with BIP32 HD output for
// the same root seed.
package hd
