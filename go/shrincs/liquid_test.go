package shrincs

import (
	"testing"
)

// TestLiquidRoundtrip exercises the SHRINCS-L constructor end-to-end:
// keygen, one stateful Sign, Verify.
func TestLiquidRoundtrip(t *testing.T) {
	seed := testSeed(0xBB)
	k, err := NewStatefulKeyLiquid(t.Context(), seed, nil)
	if err != nil {
		t.Fatalf("NewStatefulKeyLiquid: %v", err)
	}

	msg := []byte("hashsig-liquid-roundtrip")
	sig, err := k.Sign(t.Context(), msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !sig.IsStateful() {
		t.Fatal("fresh Liquid key should have produced a stateful sig")
	}
	if !verifyLiquid(k.PublicKey, msg, sig) {
		t.Fatal("Verify rejected a fresh Liquid stateful sig")
	}

	// Tamper-detection sanity: verify must reject a bit-flipped body.
	bad := &Sig{Counter: sig.Counter, Body: append([]byte(nil), sig.Body...)}
	bad.Body[0] ^= 0x01
	if verifyLiquid(k.PublicKey, msg, bad) {
		t.Fatal("Verify accepted a tampered Liquid sig")
	}
}

// verifyLiquid runs the SHRINCS verifier at SHRINCS-L fallback params.
// The on-chain `Verify` hard-codes the shipped fallback SPHINCS+; the
// Liquid path needs its own SPHINCS+ instance to dispatch the
// stateless-fallback verify correctly. Kept private to the test file
// — this package does not expose a Liquid verify entrypoint because
// Liquid is consensus-external and its wire is not pinned against
// hashsig-external ports.
func verifyLiquid(pubKey []byte, msg []byte, sig *Sig) bool {
	return verifyWithParams(pubKey, msg, sig, liquidWOTSPlusC(), liquidFallbackSPHINCS())
}
