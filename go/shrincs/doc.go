// Package shrincs is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// Package shrincs implements SHRINCS as specified by the SHRINCS BIP
// (draft v0.2.0): a composite of a stateful FXMSS component and a
// stateless SLH-DSA component under one 48-byte public key
// pk_seed || sl_root || sf_root.
//
// Keygen, Sign, Verify, SfLeafSelect and PubkeyFromSeckey are the BIP
// algorithms. Sign takes the state counter from its caller and performs
// no state management.
//
// StatefulKey adds the state management the BIP requires of a stateful
// signer: the next counter (or a record of exhaustion) is persisted
// before each stateful signature, the counter never decreases, and
// signing on one key is serialized. NewStatefulKey refuses to start over
// existing state and OpenStatefulKey refuses to run without it. A key
// whose state is unavailable, for example one restored from a seed
// backup, signs through RestoredKey, which only uses the stateless path.
//
// State reuse breaks the scheme: never copy, back up and restore, or
// share state between signers.
package shrincs
