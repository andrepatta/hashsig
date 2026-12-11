package hash

import (
	"crypto/subtle"
	"runtime"
	"sync"
)

// ConstantTimeEqual reports whether a and b are equal, in time that
// depends only on their lengths.
func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// Base2b is base_2b (BIP "Utilities"): it splits the leading outLen*b bits
// of x into outLen big-endian groups of b bits each. Bits beyond the end
// of x read as zero. Requires 0 < b <= 64 and outLen > 0.
func Base2b(x []byte, b, outLen int) []uint64 {
	if b <= 0 || b > 64 || outLen <= 0 {
		panic("hash: base_2b parameters out of range")
	}
	out := make([]uint64, outLen)
	bit := 0
	for i := range out {
		var v uint64
		for k := 0; k < b; k++ {
			var bv uint64
			if j := bit >> 3; j < len(x) {
				bv = uint64(x[j]>>(7-uint(bit&7))) & 1
			}
			v = v<<1 | bv
			bit++
		}
		out[i] = v
	}
	return out
}

// ParallelFill calls work(i) for every i in [0, n), spreading the calls
// over GOMAXPROCS goroutines. Each index must write only its own output.
func ParallelFill(n int, work func(i int)) {
	workers := runtime.GOMAXPROCS(0)
	if workers > n {
		workers = n
	}
	if workers <= 1 {
		for i := 0; i < n; i++ {
			work(i)
		}
		return
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	next := 0
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				i := next
				next++
				mu.Unlock()
				if i >= n {
					return
				}
				work(i)
			}
		}()
	}
	wg.Wait()
}
