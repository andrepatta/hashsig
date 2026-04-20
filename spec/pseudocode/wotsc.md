# WOTS-TW (§4) and WOTS+C (§5)

Winternitz one-time signatures in two flavors:

- **WOTS-TW** — the tweakable-hash Winternitz variant used as the leaf
  authenticator inside XMSS / SPHINCS+ hypertrees. Carries an explicit
  base-w checksum (`len2` chains) that covers the message digits.
- **WOTS+C** — drops the explicit checksum in favor of a counter-based
  forcing step: the signer grinds a counter until the first `len1`
  base-w digits of `F(msg || counter)` sum to a fixed target `S` and
  the last `z` digits are zero. This saves `z + len2` chains of
  signature material at the cost of per-signature grinding.

Both variants share the WOTS parameters (`n`, `m`, `w`) plus their
variant-specific fields; see `spec/parameters.md` for concrete sets.

## WOTS-TW sign

```
WOTS-TW.sign(PKseed, SKseed, ADRS, msg):
    digits  = baseW(msg, w, len1)
    checksum = baseW_of_integer(sum_over_i(w - 1 - digits[i]), w, len2)
    digits  = digits || checksum

    for i in 0 .. len1 + len2 - 1:
        sk_i       = PRF(PKseed, SKseed, ADRS.withChain(i).type=WOTS_PRF)
        sig[i]     = chain(sk_i, 0, digits[i], PKseed, ADRS.type=WOTS_HASH)
    return sig
```

## WOTS-TW verify

```
WOTS-TW.pkFromSig(PKseed, ADRS, msg, sig):
    digits  = baseW(msg, w, len1) || checksum digits
    for i in 0 .. len1 + len2 - 1:
        end[i] = chain(sig[i], digits[i], w - 1 - digits[i],
                       PKseed, ADRS.type=WOTS_HASH)
    return T_l(PKseed, ADRS.type=WOTS_PK, end[0..len1+len2-1])
```

## WOTS+C sign

```
WOTS+C.sign(PKseed, SKseed, ADRS, msg):
    for counter in 0 .. 2^rBits - 1:
        digest = T_l(PKseed, ADRS.type=WOTSC_MSG, msg, toBytesBE(counter, rBits/8))
        digits = baseW(digest, w, len1)
        if sum(digits) == S and digits[len1 - z .. len1 - 1] all zero:
            break
    # sign only the first len1 - z digits; the trailing z are zero by
    # construction.
    for i in 0 .. len1 - z - 1:
        sk_i    = PRF(PKseed, SKseed, ADRS.withChain(i).type=WOTS_PRF)
        sig[i]  = chain(sk_i, 0, digits[i], PKseed, ADRS.type=WOTS_HASH)
    return sig || toBytesBE(counter, rBits/8)
```

## WOTS+C verify

```
WOTS+C.pkFromSig(PKseed, ADRS, msg, sig):
    (chainBytes, counterBytes) = split(sig, len1 - z, counterBytes())
    counter = uint64BE(counterBytes)
    digest  = T_l(PKseed, ADRS.type=WOTSC_MSG, msg, counterBytes)
    digits  = baseW(digest, w, len1)
    if sum(digits) != S or digits[len1 - z .. len1 - 1] != 0: FAIL
    for i in 0 .. len1 - z - 1:
        end[i] = chain(chainBytes[i], digits[i], w - 1 - digits[i],
                       PKseed, ADRS.type=WOTS_HASH)
    return T_l(PKseed, ADRS.type=WOTS_PK, end[0..len1-z-1])
```

The verifier returns the pk over exactly the `len1 - z` message-covering
chain tops. The `z` trailing zero-digit chains are bound into the leaf
implicitly via the containing XMSS / SPHINCS+ tree — the enclosing
construction requires signer and verifier to agree on `ℓ = len1 - z`.

## Wire layout

```
WOTS-TW sig: [ℓ · n bytes chain tops]                    where ℓ = len1 + len2
WOTS+C sig:  [ℓ · n bytes chain tops][⌈rBits/8⌉ bytes BE counter]
             where ℓ = len1 - z
```

## ADRS types used

```
WOTS_HASH = 0    chain-step F evaluations during sign / pkFromSig
WOTS_PK   = 1    T_l compression of chain tops to the leaf pk
WOTS_PRF  = 5    PRF derivation of per-chain secret keys
WOTSC_MSG = 7    T_l domain for the WOTS+C counter-grinding hash
```

## ADRS type assignment for WOTS+C `T*`

Paper §5 specifies WOTS+C's counter-grinding hash as a dedicated
tweakable-hash invocation `d = Th(P, T*, m ‖ count)`. `T*` is treated
abstractly as a tweak domain distinct from every other `Th` call in
the scheme; the paper does not prescribe a numeric value for the
SPHINCS+ ADRS type field.

SPHINCS+ reserves ADRS type values 0..6:

```
0  WOTS_HASH
1  WOTS_PK
2  TREE
3  FORS_TREE
4  FORS_ROOTS
5  WOTS_PRF
6  FORS_PRF
```

hashsig assigns the smallest free value, `7`, as the concrete `T*`
and uses it for every WOTS+C trial-hash call (`WOTSC_MSG` in the
table above).

**Port contract.** A cross-language implementation MUST use the same
numeric value (7) for `WOTSC_MSG`. Any other value domain-separates
into a different hash: the digests feeding `baseW(digest, w, len1)`
would diverge, and signer and verifier in different implementations
would disagree on the very first digit.

Deriving the counter hash from `PRFmsg` instead of a dedicated ADRS
tweak is not a valid alternative: paper §5 specifies `Th`, not `PRF`,
so a `PRFmsg`-based construction falls outside the paper.
