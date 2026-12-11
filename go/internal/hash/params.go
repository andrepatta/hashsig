package hash

// Parameters of the single SHRINCS parameter set (BIP "Parameters").
const (
	WotsCChainBits  = 4
	WotsTwChainBits = 4
	SphxLayerCount  = 5
	SphxXmssHeight  = 9
	SphxForsHeight  = 13
	SphxForsCount   = 10
	FxmssHeight     = 255
	BxmssMaxDepth   = 64
	FxmssIndexBits  = 64
)

// N is the byte length of every tweakable-hash and PRF output.
const N = 16

// Derived constants (BIP "Derived Constants").
const (
	WotsTwChainCount1 = (128 + WotsTwChainBits - 1) / WotsTwChainBits
	WotsTwChecksumMax = WotsTwChainCount1 * (1<<WotsTwChainBits - 1)
	// WotsTwChainCount2 is the number of base-2^WotsTwChainBits digits
	// needed to represent WotsTwChecksumMax (SLH-DSA Algorithm 1). For
	// the fixed parameter set, 480 needs 9 bits: three 4-bit digits.
	WotsTwChainCount2 = 3
	WotsTwChainCount  = WotsTwChainCount1 + WotsTwChainCount2
	WotsTwChainsSize  = WotsTwChainCount * N

	WotsCChainCount  = (128 + WotsCChainBits - 1) / WotsCChainBits
	WotsCChainsSize  = WotsCChainCount * N
	WotsCConstantSum = ((WotsCChainCount-1)*(1<<WotsCChainBits-1) + 1<<WotsCChainBits -
		1<<(WotsCChainBits*WotsCChainCount-128) + 1) / 2

	SphxXmssSignatureSize  = WotsTwChainsSize + N*SphxXmssHeight
	HypertreeSignatureSize = SphxLayerCount * SphxXmssSignatureSize

	FxmssSignatureSizeMin = 2 + WotsCChainsSize + N
	FxmssSignatureSizeMax = 2 + WotsCChainsSize + N*FxmssHeight

	ShrincsSfSignatureSizeMin = 1 + N + 1 + FxmssSignatureSizeMin
	ShrincsSfSignatureSizeMax = 1 + N + 8 + FxmssSignatureSizeMax

	ForsDigestSize    = (SphxForsCount*SphxForsHeight + 7) / 8
	ForsSignatureSize = N * SphxForsCount * (SphxForsHeight + 1)

	SphxTreeIndexBits       = SphxXmssHeight * (SphxLayerCount - 1)
	SphxDigestTreeIndexSize = (SphxTreeIndexBits + 7) / 8
	SphxDigestLeafIndexSize = (SphxXmssHeight + 7) / 8
	SphxDigestPrefixSize    = ForsDigestSize + SphxDigestTreeIndexSize + SphxDigestLeafIndexSize

	SphxSignatureSize      = N + ForsSignatureSize + HypertreeSignatureSize
	ShrincsSlSignatureSize = 1 + SphxSignatureSize
)

// FXMSS tree shapes (BIP "Tree Shapes").
const (
	FxmssShapeUnbalanced = 0
	FxmssShapeBalanced   = 1
)

// The stateful and stateless signature shapes are told apart by length
// and indicator byte; the largest stateful signature must stay smaller
// than a stateless one.
var _ [ShrincsSlSignatureSize - ShrincsSfSignatureSizeMax - 1]struct{}
