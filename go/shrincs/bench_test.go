package shrincs

import "testing"

func BenchmarkKeygenUXMSS255(b *testing.B) {
	seed := make([]byte, SeedSize)
	for i := 0; i < b.N; i++ {
		if _, _, err := Keygen(seed, Unbalanced(255)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignStateless(b *testing.B) {
	sk, _, err := Keygen(make([]byte, SeedSize), Unbalanced(1))
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 32)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Sign(msg, nil, sk, nil, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignStatefulUXMSS255(b *testing.B) {
	sk, _, err := Keygen(make([]byte, SeedSize), Unbalanced(255))
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 32)
	ctr := uint64(3)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Sign(msg, nil, sk, &ctr, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyStateless(b *testing.B) {
	sk, pk, err := Keygen(make([]byte, SeedSize), Unbalanced(1))
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 32)
	sig, err := Sign(msg, nil, sk, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !Verify(msg, sig, nil, pk) {
			b.Fatal("verify failed")
		}
	}
}
