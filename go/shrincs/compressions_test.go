package shrincs

import (
	"testing"

	"github.com/andrepatta/hashsig/go/internal/hash"
)

// The BIP's "Performance" section states exact SHA-256 compression counts
// (pk_seed midstate cached, 32-byte message, empty context). Counting
// compressions while running the Go implementation checks that it
// performs the same hash invocations the specification does.

func countKeygen(t *testing.T, st Structure) uint64 {
	t.Helper()
	seed := make([]byte, SeedSize)
	hash.StartCounting()
	_, _, err := Keygen(seed, st)
	n := hash.StopCounting()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestKeygenCompressions(t *testing.T) {
	cases := []struct {
		name string
		st   Structure
		want uint64
	}{
		{"UXMSS_31_KEYGEN_COMPRESSIONS", Unbalanced(31), 309054},
		{"UXMSS_255_KEYGEN_COMPRESSIONS", Unbalanced(255), 425982},
		{"BXMSS_5_KEYGEN_COMPRESSIONS", Balanced(5), 309054},
		{"BXMSS_8_KEYGEN_COMPRESSIONS", Balanced(8), 425982},
		{"BXMSS_10_KEYGEN_COMPRESSIONS", Balanced(10), 826878},
		{"BXMSS_12_KEYGEN_COMPRESSIONS", Balanced(12), 2430462},
	}
	for _, c := range cases {
		if testing.Short() && c.st.Depth > 8 && c.st.Shape == ShapeBalanced {
			continue
		}
		if got := countKeygen(t, c.st); got != c.want {
			t.Errorf("%s: %d compressions, BIP states %d", c.name, got, c.want)
		}
	}
}

func TestStatefulVerifyCompressions(t *testing.T) {
	seed := make([]byte, SeedSize)
	seed[0] = 1
	msg := make([]byte, 32)
	sk, pk, err := Keygen(seed, Unbalanced(255))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		ctr  uint64
		want uint64
	}{
		// Depth-1 leaf: the shortest authentication path.
		{"STATEFUL_VERIFY_COMPRESSIONS_MIN", 0, 255},
		// Depth-255 leaf: the longest authentication path.
		{"STATEFUL_VERIFY_COMPRESSIONS_MAX", 254, 509},
	} {
		ctr := c.ctr
		sig, err := Sign(msg, nil, sk, &ctr, nil)
		if err != nil {
			t.Fatal(err)
		}
		hash.StartCounting()
		ok := Verify(msg, sig, nil, pk)
		got := hash.StopCounting()
		if !ok {
			t.Fatalf("%s: signature does not verify", c.name)
		}
		if got != c.want {
			t.Errorf("%s: %d compressions, BIP states %d", c.name, got, c.want)
		}
	}
}

// The stateless verification cost depends on the signed message; every
// verification must fall within the BIP's stated range.
func TestStatelessVerifyCompressionsInRange(t *testing.T) {
	seed := make([]byte, SeedSize)
	seed[0] = 2
	sk, pk, err := Keygen(seed, Unbalanced(1))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		msg := make([]byte, 32)
		msg[0] = byte(i)
		sig, err := Sign(msg, nil, sk, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		hash.StartCounting()
		ok := Verify(msg, sig, nil, pk)
		got := hash.StopCounting()
		if !ok || got < 467 || got > 2792 {
			t.Errorf("message %d: verify ok=%v with %d compressions, BIP range [467, 2792]", i, ok, got)
		}
	}
}
