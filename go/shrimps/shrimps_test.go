package shrimps

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/andrepatta/hashsig/go/state"
	"github.com/andrepatta/hashsig/go/state/filestate"
)

// TestCompactW256SPHINCSSize pins the byte arithmetic for the
// w=256 compact variant (Delving thread 2355 follow-up exploration).
// Without this anchor the `compactW256SPHINCS` factory has no
// in-package caller; the assertion doubles as both a lint keep-alive
// and a readable derivation of the 2292 B sig figure.
func TestCompactW256SPHINCSSize(t *testing.T) {
	sp := compactW256SPHINCS()
	if err := sp.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	// SigSize = 2N + (k+m_max)·N + d·(WOTS+C.SigSize + h/d · N)
	//         = 32 + (8+105)·16 + 1·(260 + 12·16)
	//         = 32 + 1808 + 452
	//         = 2292.
	const want = 2292
	if got := sp.SigSize(); got != want {
		t.Fatalf("SigSize: got %d want %d", got, want)
	}
}

// Tiny budgets keep the auto-switch test tractable. Production
// geometry is nDev=1024, nDsig=1; for tests use 2 each so we exhaust
// the compact budget quickly.
const (
	testNDev  uint32 = 2
	testNDsig uint32 = 2
)

func testSeed(b byte) (s [32]byte) {
	for i := range s {
		s[i] = b
	}
	return s
}

func tmpState(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "shrimps.state")
}

// newTestKey constructs a Key at the shipped paper SPHINCS+ params on both
// the compact and fallback instances.
// newTestKey is the default single-device test constructor. The
// returned Key is auto-Closed on test completion via t.Cleanup so the
// registry slot is released between tests. Tests that need multiple
// Keys from the same seed (e.g. reload-after-close) must Close the
// first explicitly before constructing the second.
func newTestKey(t *testing.T, seed [32]byte, stateFile string, nDev, nDsig uint32) (*Key, error) {
	t.Helper()
	return newTestKeyDev(t, seed, "", stateFile, nDev, nDsig)
}

func newTestKeyDev(t *testing.T, seed [32]byte, device DeviceID, stateFile string, nDev, nDsig uint32) (*Key, error) {
	t.Helper()
	k, err := newKeyWithParams(context.Background(), seed, device, filestate.New(stateFile), nDev, nDsig,
		compactSPHINCS(), fallbackSPHINCS())
	if k != nil {
		t.Cleanup(func() { _ = k.Close() })
	}
	return k, err
}

// verifyTest verifies a sig produced by a newTestKey key.
func verifyTest(commitment [32]byte, msg []byte, sig *Sig) bool {
	return verifyWithParams(commitment, msg, sig,
		compactSPHINCS(), fallbackSPHINCS())
}

func TestRoundTripCompact(t *testing.T) {
	k, err := newTestKey(t, testSeed(0x51), tmpState(t), testNDev, testNDsig)
	if err != nil {
		t.Fatal(err)
	}
	if k.PublicKey == ([32]byte{}) {
		t.Fatal("zero-valued PublicKey")
	}
	msg := []byte("shrimps compact msg")
	sig, err := k.Sign(t.Context(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if sig.UsesFallback {
		t.Fatal("expected compact tag on fresh key")
	}
	if !verifyTest(k.PublicKey, msg, sig) {
		t.Fatal("verify failed for compact signature")
	}
}

func TestAutoSwitchToFallback(t *testing.T) {
	k, err := newTestKey(t, testSeed(0x52), tmpState(t), testNDev, testNDsig)
	if err != nil {
		t.Fatal(err)
	}
	budget := uint64(k.NDev) * uint64(k.NDsig)
	for i := uint64(0); i < budget; i++ {
		sig, err := k.Sign(t.Context(), []byte("m"))
		if err != nil {
			t.Fatalf("compact sig #%d: %v", i, err)
		}
		if sig.UsesFallback {
			t.Fatalf("sig #%d: expected compact tag", i)
		}
	}
	sig, err := k.Sign(t.Context(), []byte("fallback"))
	if err != nil {
		t.Fatalf("post-switch sign: %v", err)
	}
	if !sig.UsesFallback {
		t.Fatal("expected fallback tag after compact budget exhausted")
	}
	if !verifyTest(k.PublicKey, []byte("fallback"), sig) {
		t.Fatal("verify failed for fallback signature")
	}
}

func TestHardExhaustionReturnsError(t *testing.T) {
	k, err := newTestKey(t, testSeed(0x53), tmpState(t), testNDev, testNDsig)
	if err != nil {
		t.Fatal(err)
	}
	total := uint64(k.NDev)*uint64(k.NDsig) + uint64(k.NDev)
	for i := uint64(0); i < total; i++ {
		if _, err := k.Sign(t.Context(), []byte("m")); err != nil {
			t.Fatalf("sig #%d: %v", i, err)
		}
	}
	if _, err := k.Sign(t.Context(), []byte("m")); err != ErrCounterExhausted {
		t.Fatalf("expected ErrCounterExhausted, got %v", err)
	}
}

func TestCounterPersistsAcrossReload(t *testing.T) {
	path := tmpState(t)
	seed := testSeed(0x54)
	k, err := newTestKey(t, seed, path, testNDev, testNDsig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Sign(t.Context(), []byte("m")); err != nil {
		t.Fatal(err)
	}
	if k.DeviceCounter != 1 {
		t.Fatalf("in-memory counter: got %d want 1", k.DeviceCounter)
	}
	// Release the device slot before reconstructing from disk — the
	// registry treats (seed, "") as still-in-use until Close.
	if err := k.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	k2, err := newTestKey(t, seed, path, testNDev, testNDsig)
	if err != nil {
		t.Fatal(err)
	}
	if k2.DeviceCounter != 1 {
		t.Fatalf("reloaded counter: got %d want 1", k2.DeviceCounter)
	}
}

func TestPersistBeforeSign(t *testing.T) {
	path := tmpState(t)
	k, err := newTestKey(t, testSeed(0x55), path, testNDev, testNDsig)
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
	if data[7] != 0x01 {
		t.Fatalf("device counter LSB after one sign: got 0x%X want 0x01", data[7])
	}
}

func TestVerifyRejectsWrongMessage(t *testing.T) {
	k, _ := newTestKey(t, testSeed(0x56), tmpState(t), testNDev, testNDsig)
	sig, err := k.Sign(t.Context(), []byte("original"))
	if err != nil {
		t.Fatal(err)
	}
	if verifyTest(k.PublicKey, []byte("tampered"), sig) {
		t.Fatal("verify accepted different message")
	}
}

func TestVerifyRejectsWrongCommitment(t *testing.T) {
	k1, _ := newTestKey(t, testSeed(0x57), tmpState(t), testNDev, testNDsig)
	k2, _ := newTestKey(t, testSeed(0x58), tmpState(t), testNDev, testNDsig)
	sig, err := k1.Sign(t.Context(), []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if verifyTest(k2.PublicKey, []byte("m"), sig) {
		t.Fatal("verify accepted sig under unrelated commitment")
	}
}

func TestVerifyRejectsTamperedSiblingPK(t *testing.T) {
	k, _ := newTestKey(t, testSeed(0x59), tmpState(t), testNDev, testNDsig)
	sig, err := k.Sign(t.Context(), []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	bad := &Sig{
		UsesFallback:  sig.UsesFallback,
		DeviceCounter: sig.DeviceCounter,
		Body:          bytes.Clone(sig.Body),
	}
	// Sibling pk sits at the tail of Body — last shrimpsN bytes.
	bad.Body[len(bad.Body)-1] ^= 0xff
	if verifyTest(k.PublicKey, []byte("m"), bad) {
		t.Fatal("verify accepted tampered sibling pk")
	}
}

func TestSigSerializationRoundTrip(t *testing.T) {
	k, _ := newTestKey(t, testSeed(0x5A), tmpState(t), testNDev, testNDsig)
	sig, err := k.Sign(t.Context(), []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	wire := SerializeSig(sig)
	back, err := DeserializeSig(wire)
	if err != nil {
		t.Fatal(err)
	}
	if back.UsesFallback != sig.UsesFallback ||
		back.DeviceCounter != sig.DeviceCounter ||
		!bytes.Equal(back.Body, sig.Body) {
		t.Fatal("serialize/deserialize round-trip mismatch")
	}
	if !verifyTest(k.PublicKey, []byte("m"), back) {
		t.Fatal("verify failed after serialize round-trip")
	}
}

func TestStateFileCorruptedRejected(t *testing.T) {
	path := tmpState(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte{0x00, 0x01, 0x02}, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := newTestKey(t, testSeed(0x5B), path, testNDev, testNDsig)
	if err != ErrStateCorrupted {
		t.Fatalf("expected ErrStateCorrupted, got %v", err)
	}
}

func TestSlotHealth(t *testing.T) {
	k, _ := newTestKey(t, testSeed(0x5C), tmpState(t), testNDev, testNDsig)
	if k.SlotHealth() != 0.0 {
		t.Fatalf("fresh key slot health: got %v want 0.0", k.SlotHealth())
	}
	_, _ = k.Sign(t.Context(), []byte("m"))
	if got := k.SlotHealth(); got <= 0.0 || got > 1.0 {
		t.Fatalf("post-sign slot health out of range: %v", got)
	}
}
