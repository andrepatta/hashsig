# Background paper

> **Hash-based Signature Schemes for Bitcoin**
> Mikhail Kudinov and Jonas Nick
> IACR ePrint 2025/2203, revision 2025-12-05
> <https://eprint.iacr.org/2025/2203>

The paper surveys hash-based signature constructions for Bitcoin and
introduces the SHRINCS idea of pairing a stateful and a stateless scheme
under one key. hashsig implements the SHRINCS BIP (`third_party/shrincs-bip`), which
fixes the concrete construction, parameters and encodings; where the two
differ, the BIP applies. The paper is kept here as background.
