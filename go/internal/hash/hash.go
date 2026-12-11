package hash

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	gohash "hash"
	"sync/atomic"
)

// Node is a 16-byte tweakable-hash output.
type Node = [N]byte

// Ctx carries the public seed of one key pair together with the SHA-256
// midstate of pk_seed || zeros(48). Every tweakable hash function and PRF
// begins with that 64-byte block (BIP "Padding"), so the midstate is
// computed when the context is created and cloned per call.
type Ctx struct {
	PKSeed [N]byte
	mid    gohash.Hash
}

// NewCtx returns the hashing context for pkSeed, which must be 16 bytes.
func NewCtx(pkSeed []byte) *Ctx {
	if len(pkSeed) != N {
		panic("hash: pk_seed must be 16 bytes")
	}
	c := &Ctx{mid: sha256.New()}
	copy(c.PKSeed[:], pkSeed)
	var block [64]byte
	copy(block[:], pkSeed)
	c.mid.Write(block[:])
	return c
}

func (c *Ctx) begin() gohash.Hash {
	h, err := c.mid.(gohash.Cloner).Clone()
	if err != nil {
		panic("hash: sha256 midstate clone: " + err.Error())
	}
	return h
}

// tweak computes sha256(pk_seed || zeros(48) || adrs || parts...)[:16].
func (c *Ctx) tweak(adrs []byte, parts ...[]byte) Node {
	h := c.begin()
	h.Write(adrs)
	n := len(adrs)
	for _, p := range parts {
		h.Write(p)
		n += len(p)
	}
	countTweak(n)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	var out Node
	copy(out[:], sum[:N])
	if f := injector.Load(); f != nil {
		(*f)(adrs, &out)
	}
	return out
}

// F hashes one 16-byte input: chain steps and FORS leaves.
func (c *Ctx) F(adrs ADRS, m1 []byte) Node { return c.tweak(adrs[:], m1) }

// H combines two 16-byte child nodes into their parent.
func (c *Ctx) H(adrs ADRS, left, right []byte) Node { return c.tweak(adrs[:], left, right) }

// TSl compresses WOTS-TW chain tips into a WOTS-TW public key.
func (c *Ctx) TSl(adrs ADRS, ml []byte) Node { return c.tweak(adrs[:], ml) }

// TSf compresses WOTS+C chain tips into a WOTS+C public key.
func (c *Ctx) TSf(adrs ADRS, ml []byte) Node { return c.tweak(adrs[:], ml) }

// Tk compresses FORS tree roots into a FORS public key.
func (c *Ctx) Tk(adrs ADRS, mk []byte) Node { return c.tweak(adrs[:], mk) }

// HGrind hashes a WOTS+C digest and grinding counter. Only the leading 10
// bytes of the address (height, index, type) are hashed.
func (c *Ctx) HGrind(adrs ADRS, digest []byte, counter uint16) Node {
	var tail [10]byte
	binary.BigEndian.PutUint16(tail[8:], counter)
	return c.tweak(adrs[:10], digest, tail[:])
}

// PRF derives a 16-byte secret from skSeed under adrs.
func (c *Ctx) PRF(skSeed []byte, adrs ADRS) Node { return c.tweak(adrs[:], skSeed) }

// Sha256 is the plain SHA-256 hash.
func Sha256(parts ...[]byte) [32]byte {
	h := sha256.New()
	n := 0
	for _, p := range parts {
		h.Write(p)
		n += len(p)
	}
	countPlain(n)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// HmacSha256 is HMAC-SHA256 with a key of at most 64 bytes.
func HmacSha256(key []byte, parts ...[]byte) [32]byte {
	if len(key) > 64 {
		panic("hash: hmac key longer than 64 bytes")
	}
	m := hmac.New(sha256.New, key)
	n := 0
	for _, p := range parts {
		m.Write(p)
		n += len(p)
	}
	countPlain(64 + n)
	countPlain(64 + 32)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

func leafBytes(leafHeight uint8, leafIndex uint64) [9]byte {
	var b [9]byte
	b[0] = leafHeight
	binary.BigEndian.PutUint64(b[1:], leafIndex)
	return b
}

// HMsgSl is H_msg_sl: the stateless signing digest.
//
//	sha256(R || pk_seed || sha256(R || pk_seed || sl_root || M) || zeros(4))
func HMsgSl(r, pkSeed, slRoot, m []byte) [32]byte {
	inner := Sha256(r, pkSeed, slRoot, m)
	return Sha256(r, pkSeed, inner[:], make([]byte, 4))
}

// HMsgSf is H_msg_sf: the stateful signing digest.
//
//	sha256(R || pk_seed || sha256(R || pk_seed || sf_root || leaf || M) || leaf)
//
// where leaf = to_bytes(leafHeight, 1) || to_bytes(leafIndex, 8).
func HMsgSf(r, pkSeed, sfRoot []byte, leafHeight uint8, leafIndex uint64, m []byte) [32]byte {
	leaf := leafBytes(leafHeight, leafIndex)
	inner := Sha256(r, pkSeed, sfRoot, leaf[:], m)
	return Sha256(r, pkSeed, inner[:], leaf[:])
}

// PRFMsgSl is PRF_msg_sl: the stateless per-message randomizer.
func PRFMsgSl(skPRF, optRand, m []byte) Node {
	sum := HmacSha256(skPRF, optRand, m)
	var out Node
	copy(out[:], sum[:N])
	return out
}

// PRFMsgSf is PRF_msg_sf: the stateful per-message randomizer. The HMAC
// key is sk_prf || replicate(0xFF, 48).
func PRFMsgSf(skPRF, pkSeed []byte, leafHeight uint8, leafIndex uint64, m []byte) Node {
	var key [64]byte
	copy(key[:], skPRF)
	for i := N; i < 64; i++ {
		key[i] = 0xFF
	}
	leaf := leafBytes(leafHeight, leafIndex)
	sum := HmacSha256(key[:], pkSeed, leaf[:], m)
	var out Node
	copy(out[:], sum[:N])
	return out
}

// Compression counting. The BIP states its performance figures in SHA-256
// compressions with the pk_seed midstate cached; the counter reproduces
// that accounting so tests can check the algorithm structure against
// those figures.

var (
	counting     atomic.Bool
	compressions atomic.Uint64
)

func blocks(n int) uint64 { return uint64((n + 9 + 63) / 64) }

// countTweak records a tweakable hash over the cached 64-byte block plus
// n further bytes.
func countTweak(n int) {
	if counting.Load() {
		compressions.Add(blocks(64+n) - 1)
	}
}

func countPlain(n int) {
	if counting.Load() {
		compressions.Add(blocks(n))
	}
}

// FaultInjector is called with the address and output of every tweakable
// hash and PRF evaluation, and may alter the output. Tests use it to
// simulate computation faults; it is never set otherwise.
type FaultInjector func(adrs []byte, out *Node)

var injector atomic.Pointer[FaultInjector]

// SetFaultInjector installs f, or removes the injector when f is nil.
func SetFaultInjector(f FaultInjector) {
	if f == nil {
		injector.Store(nil)
		return
	}
	injector.Store(&f)
}

// StartCounting resets the compression counter and enables it.
func StartCounting() {
	compressions.Store(0)
	counting.Store(true)
}

// StopCounting disables the compression counter and returns its value.
func StopCounting() uint64 {
	counting.Store(false)
	return compressions.Load()
}
