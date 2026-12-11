package wotstw

import (
	"github.com/andrepatta/hashsig/go/internal/hash"
)

const (
	chainCount  = hash.WotsTwChainCount
	chainCount1 = hash.WotsTwChainCount1
	chainCount2 = hash.WotsTwChainCount2
	chainBits   = hash.WotsTwChainBits
	chainMax    = 1<<chainBits - 1

	// SignatureSize is the byte length of a WOTS-TW signature.
	SignatureSize = hash.WotsTwChainsSize
)

// ChainIter is wots_tw_chain_iter: it advances node from chain position
// start to stop. Requires start <= stop < 2^WOTS_TW_CHAIN_BITS.
func ChainIter(c *hash.Ctx, node hash.Node, start, stop uint32, layer uint8, tree uint64, keypair, chain uint32) hash.Node {
	if start > stop || stop > chainMax {
		panic("wotstw: chain bounds out of range")
	}
	for j := start; j < stop; j++ {
		node = c.F(hash.WotsTwHash(layer, tree, keypair, chain, j), node[:])
	}
	return node
}

// MessageToIndexes is wots_tw_message_to_indexes: it maps a 16-byte
// message to WOTS_TW_CHAIN_COUNT chain indexes, the message digits followed
// by the checksum digits (most significant first).
func MessageToIndexes(msg []byte) []uint32 {
	if len(msg) != hash.N {
		panic("wotstw: message must be 16 bytes")
	}
	digits := hash.Base2b(msg, chainBits, chainCount1)
	out := make([]uint32, chainCount)
	sum := 0
	for i, d := range digits {
		out[i] = uint32(d)
		sum += int(d)
	}
	checksum := hash.WotsTwChecksumMax - sum
	for i := 0; i < chainCount2; i++ {
		out[chainCount-1-i] = uint32(checksum>>(chainBits*i)) & chainMax
	}
	return out
}

func secret(c *hash.Ctx, skSeed []byte, layer uint8, tree uint64, keypair, chain uint32) hash.Node {
	return c.PRF(skSeed, hash.WotsTwPrf(layer, tree, keypair, chain))
}

// PubkeyGen is wots_tw_pubkey_gen.
func PubkeyGen(c *hash.Ctx, skSeed []byte, layer uint8, tree uint64, keypair uint32) hash.Node {
	var tips [SignatureSize]byte
	for i := uint32(0); i < chainCount; i++ {
		sk := secret(c, skSeed, layer, tree, keypair, i)
		tip := ChainIter(c, sk, 0, chainMax, layer, tree, keypair, i)
		copy(tips[i*hash.N:], tip[:])
	}
	return c.TSl(hash.WotsTwPk(layer, tree, keypair), tips[:])
}

// Sign is wots_tw_sign. It returns a SignatureSize-byte signature.
func Sign(c *hash.Ctx, msg, skSeed []byte, layer uint8, tree uint64, keypair uint32) []byte {
	idx := MessageToIndexes(msg)
	sig := make([]byte, SignatureSize)
	for i := uint32(0); i < chainCount; i++ {
		sk := secret(c, skSeed, layer, tree, keypair, i)
		v := ChainIter(c, sk, 0, idx[i], layer, tree, keypair, i)
		copy(sig[i*hash.N:], v[:])
	}
	return sig
}

// PubkeyFromSig is wots_tw_pubkey_from_sig. sig must be SignatureSize bytes.
func PubkeyFromSig(c *hash.Ctx, sig, msg []byte, layer uint8, tree uint64, keypair uint32) hash.Node {
	if len(sig) != SignatureSize {
		panic("wotstw: signature has wrong length")
	}
	idx := MessageToIndexes(msg)
	var tips [SignatureSize]byte
	for i := uint32(0); i < chainCount; i++ {
		var node hash.Node
		copy(node[:], sig[i*hash.N:(i+1)*hash.N])
		tip := ChainIter(c, node, idx[i], chainMax, layer, tree, keypair, i)
		copy(tips[i*hash.N:], tip[:])
	}
	return c.TSl(hash.WotsTwPk(layer, tree, keypair), tips[:])
}
