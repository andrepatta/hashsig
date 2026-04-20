# Static-backup aggregated sweep

## Status

Design note only. The proposal below originates from Delving thread
2158 post 15 (Maxwell) as a consensus-layer enhancement to SHRINCS.
hashsig ships primitives and wrappers, not consensus code; the note
exists so downstream consumers considering this feature do not
re-derive it from scratch. Nothing in `go/` implements or depends on
this construction.

## Motivation

SHRINCS pairs a stateful unbalanced-XMSS primary with a stateless
SPHINCS+ fallback under a single 32-byte public key (paper §B.3).
The stateless fallback is intentionally heavy — a full SPHINCS+
signature at paper fallback parameters is ~4036 B — and is used only
when the stateful state has been lost or corrupted.

In a typical per-key deployment, a wallet recovering from a
mnemonic-only backup must pay that ~4036 B cost per UTXO it spends.
A wallet holding many SHRINCS-derived addresses amplifies the cost
linearly. The static-backup proposal reduces that cost to a single
shared fallback signature when recovery occurs.

## Proposal (Maxwell, post 15)

The proposal has three components:

1. **Shared recovery key.** A set of SHRINCS keys is generated such
   that every key in the set commits to the same stateless-fallback
   public key. Concretely, the SHRINCS pubkey structure remains
   `PK.seed ∥ H(pk_stateful ∥ pk_stateless)`, but `pk_stateless` is
   a common value across all keys in the set while `pk_stateful`
   varies per key. Each SHRINCS pubkey is therefore distinct (the
   outer hash commits to the per-key stateful root), but all decrypt
   to the same recovery path when the fallback is used.

2. **Cross-input signature aggregation at recovery time.** A Bitcoin
   consensus rule change allows a single SPHINCS+ fallback signature
   to authorize spending multiple inputs that share the recovery
   `pk_stateless`. From post 15: *"only signature with the recovery
   key is required for multiple inputs (e.g. like cross signature
   aggregation)"*. Each input still reveals its per-key
   `pk_stateful` sibling (for the SHRINCS composite-root binding);
   the SPHINCS+ signature itself is shared across the set.

3. **One-time sweep semantics.** Recovery is scoped to a single
   "sweep all outputs" operation. The proposal does not specify a
   consensus-level enforcement of this one-time property; the
   expectation is that wallet software drains the key-set in a
   single transaction because further signing with the same
   recovery key is expensive even at the shared cost.

The thread post does not specify:

- The exact commitment structure that links SHRINCS keys into a
  recovery set (e.g. a Merkle root over per-key stateful pubs, a
  flat list, something else).
- The exact verifier algorithm for the aggregated signature — which
  sighash binds the inputs, how the per-input `pk_stateful`
  siblings enter the combined-root check, and how the witness data
  is laid out on the wire.
- Whether the consensus change is a new opcode, a taproot leaf
  variant, a new script type, or a softfork to existing SPHINCS+
  verification logic.

## Verifier obligations (derived from §B.3 + post 15)

If the consensus rule follows §B.3's composite-root binding pattern,
a stateless-path verification for a swept input needs:

- The shared `pk_stateless` (committed per-key via the composite
  root on each SHRINCS pubkey; extracted from the aggregated
  signature witness a single time and reused across inputs).
- Per-input `pk_stateful_sibling` (still 16 B overhead per input,
  matching the existing B5 stateless wire).
- One SPHINCS+ signature shared across the set, authorizing the
  aggregated sighash (whose definition is part of the consensus
  change).

Per-input, the verifier:

- Recovers `pk_stateless_cand` via `SPHINCS+.pkFromSig(msg,
  spsig, H_msg_bound_pk)` a single time, since the SPHINCS+
  signature is shared.
- Confirms `H(pk_stateful_sibling_i || pk_stateless_cand)` equals
  the input's SHRINCS composite root.

The aggregation itself — binding one SPHINCS+ signature to multiple
sighashes / multiple SHRINCS pubkeys — is the consensus-layer
mechanism this note defers to downstream consumers.

## Privacy considerations

A swept transaction with shared recovery keys reveals "these N
inputs belong to the same recovery set, and the owner is performing
a recovery-path operation." Maxwell's post acknowledges this and
argues the cost reduction outweighs the fingerprint because recovery
is rare and staggered sweeps are discouraged by the shared-signature
savings.

For wallets that prefer per-key privacy even at recovery time, the
feature is opt-in: a wallet can always fall back to the
one-input-per-signature pattern hashsig implements.

## Scope boundary

This construction is a Bitcoin consensus change, not a hashsig
library feature:

- hashsig's `SPHINCS+.Verify` / `SPHINCS+.PKFromSig` already expose
  the primitives the aggregation would compose. Adding a
  "multi-input sweep verify" entrypoint to `go/shrincs/` would
  prescribe a consensus rule the paper and the Delving thread do
  not, in concrete form, pin down.
- The aggregated sighash definition belongs to Bitcoin script /
  taproot, not to this library.
- The commitment structure linking recovery sets belongs to wallet
  policy or a dedicated descriptor, not to the primitives package.

A downstream consumer building an aggregated-sweep verifier can
reuse hashsig's `sphincs.PKFromSig` and the SHRINCS composite-root
check in `go/shrincs/shrincs.go:verifyStateless`; the glue code
(sighash definition, per-input witness layout, rule-activation
metadata) lives at the consumer's consensus-layer surface.

## References

- Delving thread 2158 post 15, Maxwell:
  `delvingbitcoin.org/t/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/2158/15`
- Blockstream blog: `blog.blockstream.com/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/`
- Paper §B.3 (unbalanced XMSS + stateless fallback composite):
  Kudinov & Nick, IACR eprint 2025/2203, revision 2025-12-05.
