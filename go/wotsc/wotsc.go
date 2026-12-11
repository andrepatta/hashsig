package wotsc

import (
	"encoding/binary"
	"errors"

	"github.com/andrepatta/hashsig/go/internal/hash"
)

const (
	chainCount = hash.WotsCChainCount
	chainBits  = hash.WotsCChainBits
	chainMax   = 1<<chainBits - 1

	// SignatureSize is the byte length of a WOTS+C signature: a 2-byte
	// grinding counter followed by the chain values.
	SignatureSize = 2 + hash.WotsCChainsSize
)

// ErrGrindExhausted reports that no 16-bit counter produced the constant
// sum (BIP error WotsCGrindExhausted).
var ErrGrindExhausted = errors.New("wotsc: no counter yields the constant sum")

// ChainIter is wots_c_chain_iter. Requires start <= stop < 2^WOTS_C_CHAIN_BITS.
func ChainIter(c *hash.Ctx, node hash.Node, start, stop uint32, height uint8, index uint64, chain uint32) hash.Node {
	if start > stop || stop > chainMax {
		panic("wotsc: chain bounds out of range")
	}
	for j := start; j < stop; j++ {
		node = c.F(hash.WotsCHash(height, index, chain, j), node[:])
	}
	return node
}

// MapDigest is wots_c_map_digest: it returns the chain indexes for
// counter, or ok=false if they do not sum to WOTS_C_CONSTANT_SUM.
func MapDigest(c *hash.Ctx, digest []byte, height uint8, index uint64, counter uint16) (indexes []uint32, ok bool) {
	if len(digest) != 32 {
		panic("wotsc: digest must be 32 bytes")
	}
	h := c.HGrind(hash.WotsCGrind(height, index), digest, counter)
	digits := hash.Base2b(h[:], chainBits, chainCount)
	indexes = make([]uint32, chainCount)
	sum := 0
	for i, d := range digits {
		indexes[i] = uint32(d)
		sum += int(d)
	}
	if sum != hash.WotsCConstantSum {
		return nil, false
	}
	return indexes, true
}

// GrindToConstantSum is wots_c_grind_to_constant_sum: it returns the
// smallest counter whose indexes reach the constant sum.
func GrindToConstantSum(c *hash.Ctx, digest []byte, height uint8, index uint64) (uint16, []uint32, error) {
	for i := 0; i < 1<<16; i++ {
		if idx, ok := MapDigest(c, digest, height, index, uint16(i)); ok {
			return uint16(i), idx, nil
		}
	}
	return 0, nil, ErrGrindExhausted
}

func secret(c *hash.Ctx, skSeed []byte, height uint8, index uint64, shape, depth uint8, chain uint32) hash.Node {
	return c.PRF(skSeed, hash.WotsCPrf(height, index, shape, depth, chain))
}

// PubkeyGen is wots_c_pubkey_gen.
func PubkeyGen(c *hash.Ctx, skSeed []byte, height uint8, index uint64, shape, depth uint8) hash.Node {
	var tips [hash.WotsCChainsSize]byte
	for i := uint32(0); i < chainCount; i++ {
		sk := secret(c, skSeed, height, index, shape, depth, i)
		tip := ChainIter(c, sk, 0, chainMax, height, index, i)
		copy(tips[i*hash.N:], tip[:])
	}
	return c.TSf(hash.WotsCPk(height, index), tips[:])
}

// Sign is wots_c_sign. It returns a SignatureSize-byte signature.
func Sign(c *hash.Ctx, digest, skSeed []byte, height uint8, index uint64, shape, depth uint8) ([]byte, error) {
	counter, idx, err := GrindToConstantSum(c, digest, height, index)
	if err != nil {
		return nil, err
	}
	sig := make([]byte, SignatureSize)
	binary.BigEndian.PutUint16(sig[:2], counter)
	for i := uint32(0); i < chainCount; i++ {
		sk := secret(c, skSeed, height, index, shape, depth, i)
		v := ChainIter(c, sk, 0, idx[i], height, index, i)
		copy(sig[2+i*hash.N:], v[:])
	}
	return sig, nil
}

// PubkeyFromSig is wots_c_pubkey_from_sig. It returns ok=false when the
// signature's counter does not reach the constant sum. sig must be
// SignatureSize bytes.
func PubkeyFromSig(c *hash.Ctx, sig, digest []byte, height uint8, index uint64) (hash.Node, bool) {
	if len(sig) != SignatureSize {
		panic("wotsc: signature has wrong length")
	}
	counter := binary.BigEndian.Uint16(sig[:2])
	idx, ok := MapDigest(c, digest, height, index, counter)
	if !ok {
		return hash.Node{}, false
	}
	var tips [hash.WotsCChainsSize]byte
	for i := uint32(0); i < chainCount; i++ {
		var node hash.Node
		copy(node[:], sig[2+i*hash.N:2+(i+1)*hash.N])
		tip := ChainIter(c, node, idx[i], chainMax, height, index, i)
		copy(tips[i*hash.N:], tip[:])
	}
	return c.TSf(hash.WotsCPk(height, index), tips[:]), true
}
