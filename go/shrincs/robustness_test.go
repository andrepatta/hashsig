package shrincs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// Malformed-input properties of Verify, after the BIP repository's fuzz
// tests: no truncation, extension, indicator byte, bit flip, random blob,
// wrong-length public key or over-long context makes a genuine signature
// verify, and none of them panics. cpp/tests/robustness_test.cpp checks
// the same properties.

// detBytes returns n deterministic pseudo-random bytes: SHA-256 of label
// and a 4-byte big-endian block counter, concatenated.
func detBytes(label string, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	var ctr [4]byte
	for i := uint32(0); len(out) < n; i++ {
		binary.BigEndian.PutUint32(ctr[:], i)
		h := sha256.Sum256(append([]byte(label), ctr[:]...))
		out = append(out, h[:]...)
	}
	return out[:n]
}

type robustFixture struct {
	msg, pk []byte
	sigs    map[string][]byte // "sf" (UXMSS depth 3, counter 0) and "sl"
}

func newRobustFixture(tb testing.TB) robustFixture {
	tb.Helper()
	sk, pk, err := Keygen(detBytes("robustness/seed", SeedSize), Unbalanced(3))
	if err != nil {
		tb.Fatal(err)
	}
	msg := []byte("fuzz-me")
	zero := uint64(0)
	sf, err := Sign(msg, nil, sk, &zero, nil)
	if err != nil {
		tb.Fatal(err)
	}
	sl, err := Sign(msg, nil, sk, nil, nil)
	if err != nil {
		tb.Fatal(err)
	}
	if !Verify(msg, sf, nil, pk) || !Verify(msg, sl, nil, pk) || sl[0] != FxmssHeight || sf[0] == FxmssHeight {
		tb.Fatal("fixture signatures are not one stateful and one stateless valid signature")
	}
	return robustFixture{msg: msg, pk: pk, sigs: map[string][]byte{"sf": sf, "sl": sl}}
}

func flipBit(b []byte, bit int) []byte {
	c := bytes.Clone(b)
	c[bit/8] ^= 0x80 >> (bit % 8)
	return c
}

func TestVerifyRejectsTruncatedAndExtended(t *testing.T) {
	f := newRobustFixture(t)
	for path, sig := range f.sigs {
		for n := 0; n < len(sig); n++ {
			if Verify(f.msg, sig[:n], nil, f.pk) {
				t.Errorf("%s: truncated to %d bytes verifies", path, n)
			}
		}
		for i, n := range []int{1, 16, 32, 1000, 8191} {
			ext := append(bytes.Clone(sig), detBytes("robustness/ext/"+path+"/"+string(rune('a'+i)), n)...)
			if Verify(f.msg, ext, nil, f.pk) {
				t.Errorf("%s: extended by %d bytes verifies", path, n)
			}
		}
		if Verify(f.msg, append(bytes.Clone(sig), 0), nil, f.pk) {
			t.Errorf("%s: extended by a zero byte verifies", path)
		}
	}
}

func TestVerifyRejectsOtherIndicators(t *testing.T) {
	f := newRobustFixture(t)
	for path, sig := range f.sigs {
		for b := 0; b < 256; b++ {
			if b == int(sig[0]) {
				continue
			}
			c := bytes.Clone(sig)
			c[0] = byte(b)
			if Verify(f.msg, c, nil, f.pk) {
				t.Errorf("%s: indicator %d verifies", path, b)
			}
		}
	}
}

func TestVerifyRejectsBitFlips(t *testing.T) {
	f := newRobustFixture(t)
	// Every bit of the stateful signature; stateless verification costs
	// far more, so its bits are sampled with a stride that visits the
	// indicator, R, FORS and every hypertree layer.
	strides := map[string]int{"sf": 1, "sl": 97}
	for path, sig := range f.sigs {
		for bit := 0; bit < 8*len(sig); bit += strides[path] {
			if Verify(f.msg, flipBit(sig, bit), nil, f.pk) {
				t.Errorf("%s: flipped signature bit %d verifies", path, bit)
			}
		}
		for bit := 0; bit < 8*len(f.pk); bit += strides[path] {
			if Verify(f.msg, sig, nil, flipBit(f.pk, bit)) {
				t.Errorf("%s: flipped public-key bit %d verifies", path, bit)
			}
		}
		for bit := 0; bit < 8*len(f.msg); bit++ {
			if Verify(flipBit(f.msg, bit), sig, nil, f.pk) {
				t.Errorf("%s: flipped message bit %d verifies", path, bit)
			}
		}
	}
}

func TestVerifyRejectsMalformedPublicKeysAndContexts(t *testing.T) {
	f := newRobustFixture(t)
	for path, sig := range f.sigs {
		for n := 0; n <= 2*PublicKeySize; n++ {
			if Verify(f.msg, sig, nil, detBytes("robustness/pk", n)) {
				t.Errorf("%s: random %d-byte public key verifies", path, n)
			}
		}
		for _, n := range []int{PublicKeySize - 1, PublicKeySize + 1} {
			pk := append(bytes.Clone(f.pk), 0)[:n]
			if Verify(f.msg, sig, nil, pk) {
				t.Errorf("%s: genuine public key resized to %d bytes verifies", path, n)
			}
		}
		for _, n := range []int{MaxContextLen + 1, 1024} {
			if Verify(f.msg, sig, detBytes("robustness/ctx", n), f.pk) {
				t.Errorf("%s: %d-byte context verifies", path, n)
			}
		}
	}
}

func TestVerifyRejectsRandomSignatures(t *testing.T) {
	f := newRobustFixture(t)
	for n := 0; n <= SlSignatureSize+32; n++ {
		if Verify(f.msg, detBytes("robustness/sig", n), nil, f.pk) {
			t.Errorf("random %d-byte signature verifies", n)
		}
	}
	// Random bodies behind every indicator byte, at the length that
	// indicator requires: a leaf at depth d needs a d-node authentication
	// path and a ceil(min(d, 64)/8)-byte leaf index.
	sfSize := func(depth int) int {
		return SfSignatureSizeMin + ((min(depth, 64)+7)/8 - 1) + 16*(depth-1)
	}
	if sfSize(1) != SfSignatureSizeMin || sfSize(FxmssHeight) != SfSignatureSizeMax {
		t.Fatal("stateful signature size formula disagrees with the BIP bounds")
	}
	for h := 0; h <= FxmssHeight; h++ {
		n := SlSignatureSize
		if h < FxmssHeight {
			n = sfSize(FxmssHeight - h)
		}
		sig := detBytes("robustness/indicator", n)
		sig[0] = byte(h)
		if Verify(f.msg, sig, nil, f.pk) {
			t.Errorf("random signature with indicator %d verifies", h)
		}
	}
}

func TestLeafSelectionIsInjective(t *testing.T) {
	check := func(st Structure, capacity uint64) {
		seen := map[[2]uint64]bool{}
		for ctr := uint64(0); ctr < capacity; ctr++ {
			c := ctr
			idx, h, ok := SfLeafSelect(st, &c)
			if !ok {
				t.Fatalf("%v: counter %d selects no leaf", st, ctr)
			}
			if seen[[2]uint64{idx, uint64(h)}] {
				t.Fatalf("%v: counter %d reuses leaf (%d, %d)", st, ctr, idx, h)
			}
			seen[[2]uint64{idx, uint64(h)}] = true
		}
		if _, _, ok := SfLeafSelect(st, &capacity); ok {
			t.Fatalf("%v: counter %d beyond capacity selects a leaf", st, capacity)
		}
		if _, _, ok := SfLeafSelect(st, nil); ok {
			t.Fatalf("%v: absent counter selects a leaf", st)
		}
	}
	for d := 1; d <= 255; d++ {
		check(Unbalanced(uint8(d)), uint64(d)+1)
	}
	for d := 1; d <= 16; d++ {
		check(Balanced(uint8(d)), 1<<d)
	}
}

// FuzzVerify checks that Verify never panics and accepts nothing but the
// fixture's genuine (message, signature, context) triples under its key.
//
//	go test -fuzz=FuzzVerify ./shrincs/ -fuzztime=60s
func FuzzVerify(f *testing.F) {
	fx := newRobustFixture(f)
	for _, sig := range fx.sigs {
		f.Add(fx.msg, sig, []byte{})
		f.Add(fx.msg, sig[:len(sig)-1], []byte{})
		f.Add(fx.msg, flipBit(sig, 8*len(sig)-1), []byte{})
		f.Add(fx.msg, sig, []byte("ctx"))
	}
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(fx.msg, []byte{FxmssHeight}, []byte{})
	f.Fuzz(func(t *testing.T, msg, sig, ctx []byte) {
		if !Verify(msg, sig, ctx, fx.pk) {
			return
		}
		genuine := bytes.Equal(msg, fx.msg) && len(ctx) == 0 &&
			(bytes.Equal(sig, fx.sigs["sf"]) || bytes.Equal(sig, fx.sigs["sl"]))
		if !genuine {
			t.Fatalf("Verify accepted msg %x ctx %x sig (%d bytes) %x...", msg, ctx, len(sig), sig[:min(len(sig), 32)])
		}
	})
}
