package hd

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

// SeedLen is the byte width of a hashsig HD seed half (32 B).
const SeedLen = 32

// ChainCodeLen is the byte width of a chain code (32 B).
const ChainCodeLen = 32

// masterLabel keys the HMAC-SHA512 call that bootstraps a
// (seed, chainCode) pair from an opaque root seed. Hashsig-specific so
// the same root seed fed through BIP32's `"Bitcoin seed"` label cannot
// yield the same output.
const masterLabel = "hashsig HD master"

// DeriveMaster bootstraps a (seed, chainCode) pair from an
// arbitrary-length rootSeed. Length is unconstrained upward (callers
// feeding a 64-byte BIP39 mnemonic-derived seed is typical) but must
// be non-empty so a zero-length input is not silently hashed.
func DeriveMaster(rootSeed []byte) (seed, chainCode []byte, err error) {
	if len(rootSeed) == 0 {
		return nil, nil, errors.New("hd: rootSeed must not be empty")
	}
	mac := hmac.New(sha512.New, []byte(masterLabel))
	mac.Write(rootSeed)
	sum := mac.Sum(nil)
	return sum[:SeedLen], sum[SeedLen:], nil
}

// DeriveChild derives a child (seed, chainCode) pair from a parent
// pair under a uint32 index. Every index is hardened (paper §14:
// "non-hardened derivation does not extend naturally to hash-based
// signature schemes"); the BIP32 high-bit flag is vestigial here and
// is not checked — the caller supplies any uint32.
func DeriveChild(parentSeed, parentChainCode []byte, index uint32) (childSeed, childChainCode []byte, err error) {
	if len(parentSeed) != SeedLen {
		return nil, nil, errors.New("hd: parentSeed must be 32 bytes")
	}
	if len(parentChainCode) != ChainCodeLen {
		return nil, nil, errors.New("hd: parentChainCode must be 32 bytes")
	}
	mac := hmac.New(sha512.New, parentChainCode)
	mac.Write(parentSeed)
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], index)
	mac.Write(idx[:])
	sum := mac.Sum(nil)
	return sum[:SeedLen], sum[SeedLen:], nil
}

// DerivePath walks `path` starting from (seed, chainCode) and returns
// the final descendant pair. Equivalent to repeated DeriveChild calls.
func DerivePath(seed, chainCode []byte, path []uint32) (childSeed, childChainCode []byte, err error) {
	cur := seed
	cc := chainCode
	for _, idx := range path {
		cur, cc, err = DeriveChild(cur, cc, idx)
		if err != nil {
			return nil, nil, err
		}
	}
	return cur, cc, nil
}
