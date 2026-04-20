// Package octopus is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package octopus implements the batched Merkle authentication-path
// algorithm (§C) from Kudinov & Nick, "Hash-based Signature Schemes
// for Bitcoin" (IACR eprint 2025/2203, Revision 2025-12-05). Given a
// set of revealed leaves, Octopus computes the minimal multiset of
// internal sibling nodes a verifier needs to reconstruct the root —
// strictly smaller than k independent auth paths once the revealed
// leaves share ancestors.
//
// OctopusMixed generalizes to leaves at mixed depths so that PORS+FP
// over a non-power-of-two tree (t = k·2^a, k not a power of 2) can
// use the same algorithm.
package octopus
