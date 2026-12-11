package shrincs

import (
	"encoding/binary"
	"errors"

	"github.com/andrepatta/hashsig/go/fxmss"
	"github.com/andrepatta/hashsig/go/internal/hash"
	"github.com/andrepatta/hashsig/go/slhdsa"
	"github.com/andrepatta/hashsig/go/wotsc"
)

// Sizes (BIP "Derived Constants" and "SHRINCS Keys").
const (
	// SeedSize is the key-generation seed length: sk_seed || sk_prf || pk_seed.
	SeedSize = 48
	// SecretKeySize is the serialized secret key length:
	// sk_seed || sk_prf || pk_seed || sl_root || sf_structure || sf_root.
	SecretKeySize = 82
	// PublicKeySize is the public key length: pk_seed || sl_root || sf_root.
	PublicKeySize = 48

	// SfSignatureSizeMin is SHRINCS_SF_SIGNATURE_SIZE_MIN.
	SfSignatureSizeMin = hash.ShrincsSfSignatureSizeMin
	// SfSignatureSizeMax is SHRINCS_SF_SIGNATURE_SIZE_MAX.
	SfSignatureSizeMax = hash.ShrincsSfSignatureSizeMax
	// SlSignatureSize is SHRINCS_SL_SIGNATURE_SIZE.
	SlSignatureSize = hash.ShrincsSlSignatureSize

	// MaxContextLen is the longest accepted context.
	MaxContextLen = 255

	// BxmssMaxDepth is BXMSS_MAX_DEPTH, the deepest balanced tree.
	BxmssMaxDepth = hash.BxmssMaxDepth
	// FxmssHeight is FXMSS_HEIGHT. It is also the indicator byte of a
	// stateless signature.
	FxmssHeight = hash.FxmssHeight
)

// Tree shapes for Structure.Shape.
const (
	ShapeUnbalanced = fxmss.ShapeUnbalanced
	ShapeBalanced   = fxmss.ShapeBalanced
)

// Errors (BIP error values).
var (
	// ErrInvalidStructure is InvalidFxmssStructure.
	ErrInvalidStructure = errors.New("shrincs: invalid FXMSS tree structure")
	// ErrContextTooLong is ContextTooLong.
	ErrContextTooLong = errors.New("shrincs: context longer than 255 bytes")
	// ErrGrindExhausted is WotsCGrindExhausted.
	ErrGrindExhausted = wotsc.ErrGrindExhausted
	// ErrFaultDetected reports that a fault countermeasure caught a
	// computation fault (BIP "Computation Faults"). No signature is
	// returned. On the stateful path the state counter it was given counts
	// as used.
	ErrFaultDetected = slhdsa.ErrFaultDetected
	// ErrInvalidSecretKey reports a secret key that is not the output of
	// Keygen for the seed and structure it contains.
	ErrInvalidSecretKey = errors.New("shrincs: secret key does not match its seed")
)

// Structure is sf_structure: the FXMSS tree shape byte followed by the
// depth byte.
//
// The structure must come from a trusted source or be validated: building
// a balanced tree of depth d takes 2^d WOTS+C key generations.
type Structure struct {
	Shape uint8
	Depth uint8
}

// Unbalanced returns the UXMSS structure of the given depth. It has
// depth+1 stateful signing slots.
func Unbalanced(depth uint8) Structure { return Structure{ShapeUnbalanced, depth} }

// Balanced returns the BXMSS structure of the given depth. It has
// 2^depth stateful signing slots.
func Balanced(depth uint8) Structure { return Structure{ShapeBalanced, depth} }

// Bytes returns the 2-byte encoding.
func (s Structure) Bytes() [2]byte { return [2]byte{s.Shape, s.Depth} }

// Validate reports ErrInvalidStructure for an unknown shape, a depth of
// zero, or a balanced depth above BXMSS_MAX_DEPTH.
func (s Structure) Validate() error {
	if s.Shape != ShapeUnbalanced && s.Shape != ShapeBalanced {
		return ErrInvalidStructure
	}
	if s.Depth == 0 {
		return ErrInvalidStructure
	}
	if s.Shape == ShapeBalanced && s.Depth > BxmssMaxDepth {
		return ErrInvalidStructure
	}
	return nil
}

// Keygen is shrincs_keygen. seed must be SeedSize bytes sampled from a
// CSPRNG. It returns the SecretKeySize-byte secret key and the
// PublicKeySize-byte public key.
func Keygen(seed []byte, st Structure) (sk, pk []byte, err error) {
	if len(seed) != SeedSize {
		return nil, nil, errors.New("shrincs: seed must be 48 bytes")
	}
	if err := st.Validate(); err != nil {
		return nil, nil, err
	}
	skSeed, skPRF, pkSeed := seed[0:16], seed[16:32], seed[32:48]
	c := hash.NewCtx(pkSeed)
	slRoot := slhdsa.Root(c, skSeed)
	sfRoot := fxmss.Node(c, skSeed, 0, fxmss.Height, st.Shape, st.Depth)

	sk = make([]byte, 0, SecretKeySize)
	sk = append(sk, skSeed...)
	sk = append(sk, skPRF...)
	sk = append(sk, pkSeed...)
	sk = append(sk, slRoot[:]...)
	sk = append(sk, st.Shape, st.Depth)
	sk = append(sk, sfRoot[:]...)
	return sk, PubkeyFromSeckey(sk), nil
}

// PubkeyFromSeckey is shrincs_pubkey_from_seckey.
func PubkeyFromSeckey(sk []byte) []byte {
	if len(sk) != SecretKeySize {
		panic("shrincs: secret key must be 82 bytes")
	}
	pk := make([]byte, 0, PublicKeySize)
	pk = append(pk, sk[32:64]...)
	return append(pk, sk[66:82]...)
}

// ValidateSecretKey checks that sk equals the output of Keygen for the
// seed and structure it contains. The BIP requires this check for every
// imported secret key. It costs a full key generation.
func ValidateSecretKey(sk []byte) error {
	if len(sk) != SecretKeySize {
		return ErrInvalidSecretKey
	}
	want, _, err := Keygen(sk[:48], Structure{sk[64], sk[65]})
	if err != nil {
		return err
	}
	if !hash.ConstantTimeEqual(want, sk) {
		return ErrInvalidSecretKey
	}
	return nil
}

// SfLeafSelect is shrincs_sf_leaf_select: the (index, height) of the
// WOTS+C leaf that stateCtr selects, or ok=false when stateCtr is nil or
// beyond the tree's leaves. st must be valid.
func SfLeafSelect(st Structure, stateCtr *uint64) (index uint64, height uint8, ok bool) {
	if st.Validate() != nil {
		panic("shrincs: leaf selection needs a valid structure")
	}
	if stateCtr == nil {
		return 0, 0, false
	}
	ctr := *stateCtr
	d := uint64(st.Depth)
	switch st.Shape {
	case ShapeUnbalanced:
		if ctr == d {
			return 0, uint8(FxmssHeight - d), true
		}
		if ctr < d {
			return 1, uint8(FxmssHeight - 1 - ctr), true
		}
	case ShapeBalanced:
		if d >= hash.FxmssIndexBits || ctr < uint64(1)<<d {
			return ctr, uint8(FxmssHeight - d), true
		}
	}
	return 0, 0, false
}

// leafIndexSize is ceildiv(min(leafDepth, FXMSS_INDEX_BITS), 8).
func leafIndexSize(leafDepth int) int {
	return (min(leafDepth, hash.FxmssIndexBits) + 7) / 8
}

func boundMessage(ctx, slRoot, msg []byte) []byte {
	out := make([]byte, 0, 2+len(ctx)+len(slRoot)+len(msg))
	out = append(out, 0, byte(len(ctx)))
	out = append(out, ctx...)
	out = append(out, slRoot...)
	return append(out, msg...)
}

// Sign is shrincs_sign. It signs statefully with the leaf stateCtr selects
// and statelessly when stateCtr is nil or selects no leaf. optRand is nil
// for deterministic stateless signing or 16 bytes of fresh randomness;
// the stateful path ignores it.
//
// Sign applies fault countermeasures (BIP "Computation Faults"): on the
// stateless path those of slhdsa.Sign; on the stateful path it verifies
// the signature against the public key in sk before returning it. A
// detected fault returns ErrFaultDetected and no signature. Without
// faults the output is exactly shrincs_sign's.
//
// sk must be the output of Keygen; check imported keys with
// ValidateSecretKey. Signing two different (msg, ctx) pairs with the same
// stateCtr breaks the scheme. The caller must persist the next counter (or
// a record of exhaustion) before calling Sign; StatefulKey does this.
func Sign(msg, ctx, sk []byte, stateCtr *uint64, optRand []byte) ([]byte, error) {
	if len(ctx) > MaxContextLen {
		return nil, ErrContextTooLong
	}
	if len(sk) != SecretKeySize {
		return nil, errors.New("shrincs: secret key must be 82 bytes")
	}
	skSeed, skPRF, pkSeed := sk[0:16], sk[16:32], sk[32:48]
	slRoot, sfRoot := sk[48:64], sk[66:82]
	st := Structure{sk[64], sk[65]}
	if err := st.Validate(); err != nil {
		return nil, err
	}

	leafIndex, leafHeight, ok := SfLeafSelect(st, stateCtr)
	if !ok {
		m := make([]byte, 0, len(sfRoot)+len(msg))
		m = append(m, sfRoot...)
		m = append(m, msg...)
		sig, err := slhdsa.Sign(m, ctx, skSeed, skPRF, pkSeed, slRoot, optRand)
		if err != nil {
			return nil, err
		}
		return append([]byte{FxmssHeight}, sig...), nil
	}

	bound := boundMessage(ctx, slRoot, msg)
	r := hash.PRFMsgSf(skPRF, pkSeed, leafHeight, leafIndex, bound)
	digest := hash.HMsgSf(r[:], pkSeed, sfRoot, leafHeight, leafIndex, bound)
	c := hash.NewCtx(pkSeed)
	fsig, err := fxmss.Sign(c, digest[:], skSeed, leafIndex, leafHeight, st.Shape, st.Depth)
	if err != nil {
		return nil, err
	}
	idxSize := leafIndexSize(FxmssHeight - int(leafHeight))
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], leafIndex)

	out := make([]byte, 0, 1+hash.N+idxSize+len(fsig))
	out = append(out, leafHeight)
	out = append(out, r[:]...)
	out = append(out, idx[8-idxSize:]...)
	out = append(out, fsig...)
	// A fault in the digest, the WOTS+C chains or the authentication path
	// yields a signature that does not verify against the cached roots.
	if !Verify(msg, out, ctx, PubkeyFromSeckey(sk)) {
		return nil, ErrFaultDetected
	}
	return out, nil
}

// Verify is shrincs_verify.
func Verify(msg, sig, ctx, pk []byte) bool {
	if len(ctx) > MaxContextLen || len(pk) != PublicKeySize || len(sig) == 0 {
		return false
	}
	pkSeed, slRoot, sfRoot := pk[0:16], pk[16:32], pk[32:48]
	indicator := sig[0]

	if indicator == FxmssHeight {
		m := make([]byte, 0, len(sfRoot)+len(msg))
		m = append(m, sfRoot...)
		m = append(m, msg...)
		return slhdsa.Verify(m, sig[1:], ctx, pkSeed, slRoot)
	}

	if len(sig) < SfSignatureSizeMin || len(sig) > SfSignatureSizeMax {
		return false
	}
	r := sig[1:17]
	leafHeight := indicator
	leafDepth := FxmssHeight - int(leafHeight)
	idxSize := leafIndexSize(leafDepth)
	var idx [8]byte
	copy(idx[8-idxSize:], sig[17:17+idxSize])
	leafIndex := binary.BigEndian.Uint64(idx[:])
	if leafDepth < hash.FxmssIndexBits && leafIndex >= uint64(1)<<leafDepth {
		return false
	}
	fsig := sig[17+idxSize:]
	if len(fsig) != fxmss.SignatureSize(leafHeight) {
		return false
	}
	bound := boundMessage(ctx, slRoot, msg)
	digest := hash.HMsgSf(r, pkSeed, sfRoot, leafHeight, leafIndex, bound)
	root, ok := fxmss.PubkeyFromSig(hash.NewCtx(pkSeed), leafIndex, leafHeight, fsig, digest[:])
	if !ok {
		return false
	}
	return hash.ConstantTimeEqual(root[:], sfRoot)
}
