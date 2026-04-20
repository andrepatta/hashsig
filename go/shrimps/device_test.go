package shrimps

import (
	"context"
	"errors"
	"testing"

	"github.com/andrepatta/hashsig/go/state/filestate"
)

// TestDeviceID_DuplicateRejected asserts that constructing a second
// Key with the same (seed, DeviceID) while the first is live returns
// ErrDeviceInUse.
func TestDeviceID_DuplicateRejected(t *testing.T) {
	seed := testSeed(0xD0)
	k1, err := newTestKeyDev(t, seed, "dev-a", tmpState(t), testNDev, testNDsig)
	if err != nil {
		t.Fatalf("first NewKey: %v", err)
	}
	_ = k1

	_, err = newTestKeyDev(t, seed, "dev-a", tmpState(t), testNDev, testNDsig)
	if !errors.Is(err, ErrDeviceInUse) {
		t.Fatalf("duplicate (seed, device): got err=%v want ErrDeviceInUse", err)
	}
}

// TestDeviceID_DifferentDevicesCoexist confirms that distinct
// DeviceIDs over the same seed may coexist — the whole point of the
// multi-device scheme.
func TestDeviceID_DifferentDevicesCoexist(t *testing.T) {
	seed := testSeed(0xD1)
	if _, err := newTestKeyDev(t, seed, "dev-a", tmpState(t), testNDev, testNDsig); err != nil {
		t.Fatalf("dev-a: %v", err)
	}
	if _, err := newTestKeyDev(t, seed, "dev-b", tmpState(t), testNDev, testNDsig); err != nil {
		t.Fatalf("dev-b: %v", err)
	}
}

// TestDeviceID_CloseReleasesSlot confirms that Close frees the slot so
// a subsequent NewKey with the same (seed, DeviceID) succeeds.
func TestDeviceID_CloseReleasesSlot(t *testing.T) {
	seed := testSeed(0xD2)
	path := tmpState(t)
	k, err := newTestKeyDev(t, seed, "persistent", path, testNDev, testNDsig)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Post-Close: same (seed, device) should construct cleanly.
	if _, err := newTestKeyDev(t, seed, "persistent", path, testNDev, testNDsig); err != nil {
		t.Fatalf("post-Close NewKey: %v", err)
	}
}

// TestDeviceID_CloseIdempotent confirms that Close may be called more
// than once without error.
func TestDeviceID_CloseIdempotent(t *testing.T) {
	k, err := newTestKeyDev(t, testSeed(0xD3), "x", tmpState(t), testNDev, testNDsig)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

// TestDeviceID_DifferentSeedsSameDeviceOK confirms the registry keys
// on (seed, device), not device alone — the same DeviceID under
// different seeds is fine.
func TestDeviceID_DifferentSeedsSameDeviceOK(t *testing.T) {
	if _, err := newTestKeyDev(t, testSeed(0xD4), "shared", tmpState(t), testNDev, testNDsig); err != nil {
		t.Fatalf("seed D4: %v", err)
	}
	if _, err := newTestKeyDev(t, testSeed(0xD5), "shared", tmpState(t), testNDev, testNDsig); err != nil {
		t.Fatalf("seed D5: %v", err)
	}
}

// FuzzDeviceRegistration exercises the (seed, device) contract under
// random inputs. The invariant: two concurrent constructions with
// identical (seed, device) must collide with ErrDeviceInUse; any
// difference in either component must succeed.
func FuzzDeviceRegistration(f *testing.F) {
	f.Add(byte(0x11), "alpha", "alpha")
	f.Add(byte(0x22), "a", "b")
	f.Add(byte(0x33), "", "")
	f.Fuzz(func(t *testing.T, seedByte byte, dev1, dev2 string) {
		seed := testSeed(seedByte)
		k1, err := newKeyWithParams(context.Background(), seed, DeviceID(dev1),
			filestate.New(tmpState(t)), testNDev, testNDsig,
			compactSPHINCS(), fallbackSPHINCS())
		if err != nil {
			t.Fatalf("first construction failed: %v", err)
		}
		t.Cleanup(func() { _ = k1.Close() })

		k2, err := newKeyWithParams(context.Background(), seed, DeviceID(dev2),
			filestate.New(tmpState(t)), testNDev, testNDsig,
			compactSPHINCS(), fallbackSPHINCS())
		sameSlot := dev1 == dev2

		switch {
		case sameSlot && !errors.Is(err, ErrDeviceInUse):
			t.Fatalf("same (seed, device) must return ErrDeviceInUse, got %v", err)
		case !sameSlot && err != nil:
			t.Fatalf("distinct devices must construct cleanly, got %v", err)
		}
		if k2 != nil {
			t.Cleanup(func() { _ = k2.Close() })
		}
	})
}
