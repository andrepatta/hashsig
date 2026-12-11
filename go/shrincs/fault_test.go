package shrincs

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
)

// ADRS byte offsets: height/layer (0), index/tree (1..8), type (9), word1
// (10..13), word2 (14..17), word3 (18..21).
const (
	adrsLayer = 0
	adrsType  = 9
)

func adrsWord(a []byte, w int) uint32 {
	o := 10 + 4*w
	return uint32(a[o])<<24 | uint32(a[o+1])<<16 | uint32(a[o+2])<<8 | uint32(a[o+3])
}

// injectFault flips one bit of the output of the first hash evaluation whose
// address matches, and reports whether it fired.
func injectFault(t *testing.T, match func(a []byte) bool) *atomic.Bool {
	t.Helper()
	var fired atomic.Bool
	hash.SetFaultInjector(func(a []byte, out *hash.Node) {
		if len(a) == hash.ADRSSize && match(a) && fired.CompareAndSwap(false, true) {
			out[0] ^= 0x01
		}
	})
	t.Cleanup(func() { hash.SetFaultInjector(nil) })
	return &fired
}

func expectFault(t *testing.T, fired *atomic.Bool, sig []byte, err error) {
	t.Helper()
	if !fired.Load() {
		t.Fatal("the fault was not injected")
	}
	if !errors.Is(err, ErrFaultDetected) || sig != nil {
		t.Fatalf("got sig=%v err=%v, want no signature and ErrFaultDetected", sig != nil, err)
	}
}

// A single faulty hash anywhere in the computation of a value that a
// WOTS-TW key signs must stop the stateless signature. Without the
// countermeasure, a fault inside a sibling subtree yields a signature that
// verifies, while the next layer's one-time key has signed a wrong root.
func TestStatelessFaultsDetected(t *testing.T) {
	sk, pk, err := Keygen(testSeed(20), Unbalanced(1))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("message")
	cases := []struct {
		name  string
		match func(a []byte) bool
	}{
		{"fors leaf", func(a []byte) bool { return a[adrsType] == hash.SlForsTree && adrsWord(a, 1) == 0 }},
		{"fors internal node", func(a []byte) bool { return a[adrsType] == hash.SlForsTree && adrsWord(a, 1) == 7 }},
		{"fors roots", func(a []byte) bool { return a[adrsType] == hash.SlForsRoots }},
		{"layer-0 wots chain", func(a []byte) bool { return a[adrsType] == hash.SlWotsTwHash && a[adrsLayer] == 0 }},
		{"layer-0 leaf", func(a []byte) bool { return a[adrsType] == hash.SlWotsTwPk && a[adrsLayer] == 0 }},
		{"layer-1 internal node", func(a []byte) bool { return a[adrsType] == hash.SlXmssTree && a[adrsLayer] == 1 }},
		{"layer-3 leaf", func(a []byte) bool { return a[adrsType] == hash.SlWotsTwPk && a[adrsLayer] == 3 }},
		{"top-layer leaf", func(a []byte) bool { return a[adrsType] == hash.SlWotsTwPk && a[adrsLayer] == 4 }},
		{"wots secret", func(a []byte) bool { return a[adrsType] == hash.SlWotsTwPrf && a[adrsLayer] == 2 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fired := injectFault(t, c.match)
			sig, err := Sign(msg, nil, sk, nil, nil)
			expectFault(t, fired, sig, err)
		})
	}
	// Without a fault the same call signs, and the signature verifies.
	sig, err := Sign(msg, nil, sk, nil, nil)
	if err != nil || !Verify(msg, sig, nil, pk) {
		t.Fatalf("fault-free signing failed: %v", err)
	}
}

// A stateful signature is verified against the cached roots before it is
// returned, so a fault in the digest, the WOTS+C chains or the
// authentication path stops it.
func TestStatefulFaultsDetected(t *testing.T) {
	sk, _, err := Keygen(testSeed(21), Unbalanced(3))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("message")
	cases := []struct {
		name  string
		match func(a []byte) bool
	}{
		{"wots+c chain", func(a []byte) bool { return a[adrsType] == hash.SfWotsCHash }},
		{"wots+c secret", func(a []byte) bool { return a[adrsType] == hash.SfWotsCPrf }},
		{"auth-path leaf", func(a []byte) bool { return a[adrsType] == hash.SfWotsCPk }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fired := injectFault(t, c.match)
			ctr := uint64(1)
			sig, err := Sign(msg, nil, sk, &ctr, nil)
			expectFault(t, fired, sig, err)
		})
	}
}

// StatefulKey passes the error through and does not sign; the counter it
// persisted before signing stays consumed.
func TestStatefulKeyFaultConsumesCounter(t *testing.T) {
	io := &memIO{}
	k, err := NewStatefulKey(testSeed(22), Unbalanced(2), io)
	if err != nil {
		t.Fatal(err)
	}
	fired := injectFault(t, func(a []byte) bool { return a[adrsType] == hash.SfWotsCHash })
	sig, err := k.Sign([]byte("m"), nil)
	expectFault(t, fired, sig, err)
	if ctr, _, err := k.Counter(); err != nil || ctr != 1 {
		t.Fatalf("ctr=%d err=%v, want 1", ctr, err)
	}
}
