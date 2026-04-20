package shrincs

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrepatta/hashsig/go/state"
	"github.com/andrepatta/hashsig/go/state/filestate"
)

func testSeed(b byte) (s [32]byte) {
	for i := range s {
		s[i] = b
	}
	return s
}

func tmpStateFile(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "shrincs.state")
}

// newTestStatefulKey constructs a StatefulKey at the shipped paper
// fallback SPHINCS+ instance. Keygen is the full ~second-scale cost;
// tests share one key where practical to amortize.
func newTestStatefulKey(seed [32]byte, stateFile string) (*StatefulKey, error) {
	return newStatefulKeyWithParams(context.Background(), seed, filestate.New(stateFile), shrincsWOTSPlusC(), fallbackSPHINCS())
}

// verifyTest verifies a sig produced by a newTestStatefulKey key.
func verifyTest(pubKey []byte, msg []byte, sig *Sig) bool {
	return verifyWithParams(pubKey, msg, sig, shrincsWOTSPlusC(), fallbackSPHINCS())
}

func TestRoundTripStateful(t *testing.T) {
	k, err := newTestStatefulKey(testSeed(0x42), tmpStateFile(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(k.PublicKey) != pubKeySize {
		t.Fatalf("PublicKey size: got %d want %d", len(k.PublicKey), pubKeySize)
	}

	msg := []byte("hello shrincs")
	sig, err := k.Sign(t.Context(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if !sig.IsStateful() {
		t.Fatal("expected stateful tag on fresh key")
	}
	if !verifyTest(k.PublicKey, msg, sig) {
		t.Fatal("verify returned false for a fresh stateful signature")
	}
}

func TestCounterAdvancesAndPersists(t *testing.T) {
	path := tmpStateFile(t)
	seed := testSeed(0x42)
	k, err := newTestStatefulKey(seed, path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := k.Sign(t.Context(), []byte("m")); err != nil {
			t.Fatalf("sign #%d: %v", i, err)
		}
	}
	if k.Counter != 3 {
		t.Fatalf("in-memory counter: got %d want 3", k.Counter)
	}
	// Reload from disk: counter must survive.
	k2, err := newTestStatefulKey(seed, path)
	if err != nil {
		t.Fatal(err)
	}
	if k2.Counter != 3 {
		t.Fatalf("reloaded counter: got %d want 3", k2.Counter)
	}
}

func TestPersistBeforeSign(t *testing.T) {
	// The persist-before-sign invariant says the state file must carry
	// counter+1 by the time Sign returns. The weaker test we can do
	// structurally is to read the file AFTER Sign and confirm the new
	// counter is already there — catching an obvious regression where
	// persist happened after sign.
	path := tmpStateFile(t)
	k, err := newTestStatefulKey(testSeed(0x11), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign(t.Context(), []byte("m")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != stateFileLen+state.CRCLen {
		t.Fatalf("state file size: got %d want %d", len(data), stateFileLen+state.CRCLen)
	}
	// Counter at offset 0, big-endian uint64.
	if data[7] != 0x01 {
		t.Fatalf("state file counter LSB: got 0x%X want 0x01 after one sign", data[7])
	}
}

func TestAutoFallbackWhenExhausted(t *testing.T) {
	// Paper §B.3's min-rule: Sign auto-falls-back to stateless after the
	// stateful body would be ≥ stateless body. At the shipped fallback
	// this triggers at q=233; iterate until we see the transition and
	// then assert the fallback sig verifies.
	k, err := newTestStatefulKey(testSeed(0x77), tmpStateFile(t))
	if err != nil {
		t.Fatal(err)
	}
	var fallbackSig *Sig
	for i := uint64(0); i < k.NumSlots(); i++ {
		sig, err := k.Sign(t.Context(), []byte("m"))
		if err != nil {
			t.Fatalf("sign #%d: %v", i, err)
		}
		if !sig.IsStateful() {
			fallbackSig = sig
			break
		}
	}
	if fallbackSig == nil {
		t.Fatal("never hit fallback within NumSlots iterations")
	}
	if !verifyTest(k.PublicKey, []byte("m"), fallbackSig) {
		t.Fatal("verify failed for stateless-path signature")
	}
}

func TestVerifyRejectsWrongMessage(t *testing.T) {
	k, err := newTestStatefulKey(testSeed(0x42), tmpStateFile(t))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := k.Sign(t.Context(), []byte("original"))
	if err != nil {
		t.Fatal(err)
	}
	if verifyTest(k.PublicKey, []byte("tampered"), sig) {
		t.Fatal("verify accepted different message")
	}
}

func TestVerifyRejectsWrongPubKey(t *testing.T) {
	k1, _ := newTestStatefulKey(testSeed(0x11), tmpStateFile(t))
	k2, _ := newTestStatefulKey(testSeed(0x22), tmpStateFile(t))
	msg := []byte("m")
	sig, err := k1.Sign(t.Context(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if verifyTest(k2.PublicKey, msg, sig) {
		t.Fatal("verify accepted sig under unrelated pubkey")
	}
}

func TestVerifyRejectsTamperedSibling(t *testing.T) {
	k, _ := newTestStatefulKey(testSeed(0x33), tmpStateFile(t))
	sig, err := k.Sign(t.Context(), []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	bad := &Sig{Counter: sig.Counter}
	bad.Body = bytes.Clone(sig.Body)
	// Flip last byte (inside the trailing pk_stateless sibling).
	bad.Body[len(bad.Body)-1] ^= 0xff
	if verifyTest(k.PublicKey, []byte("m"), bad) {
		t.Fatal("verify accepted tampered sibling pk")
	}
}

func TestSigSerializationRoundTrip(t *testing.T) {
	k, _ := newTestStatefulKey(testSeed(0x55), tmpStateFile(t))
	sig, err := k.Sign(t.Context(), []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	wire := SerializeSig(sig)
	back, err := DeserializeSig(wire)
	if err != nil {
		t.Fatal(err)
	}
	if back.Counter != sig.Counter || !bytes.Equal(back.Body, sig.Body) {
		t.Fatal("serialize/deserialize round-trip mismatch")
	}
	if !verifyTest(k.PublicKey, []byte("m"), back) {
		t.Fatal("verify failed after serialize round-trip")
	}
}

func TestStateFileCorruptedRejected(t *testing.T) {
	path := tmpStateFile(t)
	// Write garbage of unexpected length.
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte{0x00, 0x01, 0x02}, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := newTestStatefulKey(testSeed(0x42), path)
	if err != ErrStateCorrupted {
		t.Fatalf("expected ErrStateCorrupted, got %v", err)
	}
}

func TestSlotHealth(t *testing.T) {
	k, _ := newTestStatefulKey(testSeed(0x42), tmpStateFile(t))
	if k.SlotHealth() != 0.0 {
		t.Fatalf("fresh key slot health: got %v want 0.0", k.SlotHealth())
	}
	_, _ = k.Sign(t.Context(), []byte("m"))
	if got := k.SlotHealth(); got <= 0.0 || got > 1.0 {
		t.Fatalf("post-sign slot health out of range: %v", got)
	}
}
