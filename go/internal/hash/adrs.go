package hash

import "encoding/binary"

// ADRS type values (BIP "ADRS Types").
const (
	SlWotsTwHash = 0
	SlWotsTwPk   = 1
	SlXmssTree   = 2
	SlForsTree   = 3
	SlForsRoots  = 4
	SlWotsTwPrf  = 5
	SlForsPrf    = 6
	SfWotsCHash  = 16
	SfWotsCPk    = 17
	SfFxmssTree  = 18
	SfWotsCPrf   = 21
	SfWotsCGrind = 22
)

// ADRSSize is the serialized length of every address.
const ADRSSize = 22

// ADRS is a serialized 22-byte address:
//
//	height (1) || index (8) || type (1) || word1 (4) || word2 (4) || word3 (4)
//
// On the stateless path height/index are the hypertree layer and the XMSS
// tree address; on the stateful path they are the FXMSS node height and
// index. All integers are big-endian.
type ADRS [ADRSSize]byte

func pack(height uint8, index uint64, typ uint8, w1, w2, w3 uint32) ADRS {
	var a ADRS
	a[0] = height
	binary.BigEndian.PutUint64(a[1:9], index)
	a[9] = typ
	binary.BigEndian.PutUint32(a[10:14], w1)
	binary.BigEndian.PutUint32(a[14:18], w2)
	binary.BigEndian.PutUint32(a[18:22], w3)
	return a
}

// WotsTwHash is the address of one WOTS-TW chain step.
func WotsTwHash(layer uint8, tree uint64, keypair, chain, hashIndex uint32) ADRS {
	return pack(layer, tree, SlWotsTwHash, keypair, chain, hashIndex)
}

// WotsTwPrf is the address of a WOTS-TW chain secret.
func WotsTwPrf(layer uint8, tree uint64, keypair, chain uint32) ADRS {
	return pack(layer, tree, SlWotsTwPrf, keypair, chain, 0)
}

// WotsTwPk is the address of a WOTS-TW public-key compression.
func WotsTwPk(layer uint8, tree uint64, keypair uint32) ADRS {
	return pack(layer, tree, SlWotsTwPk, keypair, 0, 0)
}

// XmssTree is the address of an internal node of an SLH-DSA XMSS tree.
func XmssTree(layer uint8, tree uint64, treeHeight, treeIndex uint32) ADRS {
	return pack(layer, tree, SlXmssTree, 0, treeHeight, treeIndex)
}

// ForsTree is the address of a FORS leaf (height 0) or internal node.
func ForsTree(layer uint8, tree uint64, keypair, treeHeight, treeIndex uint32) ADRS {
	return pack(layer, tree, SlForsTree, keypair, treeHeight, treeIndex)
}

// ForsRoots is the address of the FORS root compression.
func ForsRoots(layer uint8, tree uint64, keypair uint32) ADRS {
	return pack(layer, tree, SlForsRoots, keypair, 0, 0)
}

// ForsPrf is the address of a FORS leaf secret.
func ForsPrf(layer uint8, tree uint64, keypair, treeIndex uint32) ADRS {
	return pack(layer, tree, SlForsPrf, keypair, 0, treeIndex)
}

// WotsCHash is the address of one WOTS+C chain step.
func WotsCHash(height uint8, index uint64, chain, hashIndex uint32) ADRS {
	return pack(height, index, SfWotsCHash, 0, chain, hashIndex)
}

// WotsCPrf is the address of a WOTS+C chain secret. The FXMSS tree shape
// and depth are mixed into word1 so that keys of different structures
// never share chain secrets.
func WotsCPrf(height uint8, index uint64, treeShape, treeDepth uint8, chain uint32) ADRS {
	return pack(height, index, SfWotsCPrf, uint32(treeShape)<<24|uint32(treeDepth)<<16, chain, 0)
}

// WotsCPk is the address of a WOTS+C public-key compression.
func WotsCPk(height uint8, index uint64) ADRS {
	return pack(height, index, SfWotsCPk, 0, 0, 0)
}

// WotsCGrind is the address used by H_grind.
func WotsCGrind(height uint8, index uint64) ADRS {
	return pack(height, index, SfWotsCGrind, 0, 0, 0)
}

// FxmssTree is the address of an internal FXMSS node.
func FxmssTree(height uint8, index uint64) ADRS {
	return pack(height, index, SfFxmssTree, 0, 0, 0)
}
