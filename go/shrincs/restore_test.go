package shrincs

import (
	"context"
	"testing"
)

// restoreAtTestParams builds a RestoredKey at the shipped paper
// fallback SPHINCS+ instance.
func restoreAtTestParams(seed [32]byte) (*RestoredKey, error) {
	core, err := buildCore(context.Background(), seed, shrincsWOTSPlusC(), fallbackSPHINCS())
	if err != nil {
		return nil, err
	}
	return &RestoredKey{
		Seed:      seed,
		PublicKey: core.publicKey,
		core:      core,
	}, nil
}

// TestRestoredKey_SharesPublicKey asserts that a RestoredKey exposes
// the same on-chain pubkey as the StatefulKey from the same seed, so
// sigs emitted by either type are verifiable under one pubkey.
func TestRestoredKey_SharesPublicKey(t *testing.T) {
	seed := testSeed(0xA1)
	stf, err := newTestStatefulKey(seed, tmpStateFile(t))
	if err != nil {
		t.Fatal(err)
	}
	rest, err := restoreAtTestParams(seed)
	if err != nil {
		t.Fatal(err)
	}
	if len(stf.PublicKey) != len(rest.PublicKey) {
		t.Fatalf("pubkey size mismatch: stateful %d vs restored %d", len(stf.PublicKey), len(rest.PublicKey))
	}
	for i := range stf.PublicKey {
		if stf.PublicKey[i] != rest.PublicKey[i] {
			t.Fatalf("pubkey byte %d mismatch: stateful %#x vs restored %#x", i, stf.PublicKey[i], rest.PublicKey[i])
		}
	}
}

// TestRestoredKey_SignVerifiesAsStateless confirms a RestoredKey sig
// always goes through the fallback path (IsStateful=false) and verifies
// under the combined pubkey.
func TestRestoredKey_SignVerifiesAsStateless(t *testing.T) {
	seed := testSeed(0xA2)
	rest, err := restoreAtTestParams(seed)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("restored-sign")
	sig, err := rest.Sign(context.Background(), msg)
	if err != nil {
		t.Fatalf("RestoredKey.Sign: %v", err)
	}
	if sig.IsStateful() {
		t.Fatal("RestoredKey emitted a stateful-tagged sig")
	}
	if !verifyTest(rest.PublicKey, msg, sig) {
		t.Fatal("verify rejected a restored-key fallback sig")
	}
}

// TestRestoredKey_CrossVerifiesStatefulKeyPub confirms that a sig from
// a RestoredKey verifies under the pubkey obtained from the same seed
// via a StatefulKey, so the rebuilt pubkey really matches.
func TestRestoredKey_CrossVerifiesStatefulKeyPub(t *testing.T) {
	seed := testSeed(0xA3)
	stf, err := newTestStatefulKey(seed, tmpStateFile(t))
	if err != nil {
		t.Fatal(err)
	}
	rest, err := restoreAtTestParams(seed)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("cross-verify")
	sig, err := rest.Sign(context.Background(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyTest(stf.PublicKey, msg, sig) {
		t.Fatal("RestoredKey sig did not verify under StatefulKey pubkey")
	}
}
