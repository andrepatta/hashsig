// hashsig/hashsig.h is UNAUDITED research-grade cryptography.
//
// This code is a port of an unaudited research implementation and has
// not undergone formal security review. Do not use it to secure real
// funds or production systems. Misuse of stateful hash-based signatures
// (e.g. state reuse across devices) is catastrophic and silent.
//
// hashsig implements SHRINCS as specified by the SHRINCS BIP draft
// (bitcoin/bips#2407, version 0.2.0). This header includes the public API:
//
//   hashsig/shrincs.h       SHRINCS keys, signing, verification
//   hashsig/key.h           StatefulKey and RestoredKey (state management)
//   hashsig/state.h         StateIO interface, CRC helpers
//   hashsig/filestate.h     atomic, fsync'd, CRC-checked file storage
//   hashsig/advisorylock.h  cross-process exclusive lock around a StateIO
//
// The building blocks have their own headers: slhdsa.h (stateless
// component), fors.h, xmss.h, wotstw.h, fxmss.h (stateful component),
// wotsc.h, and hash.h, adrs.h, params.h.

#ifndef HASHSIG_HASHSIG_H
#define HASHSIG_HASHSIG_H

#include <hashsig/advisorylock.h>
#include <hashsig/filestate.h>
#include <hashsig/key.h>
#include <hashsig/params.h>
#include <hashsig/result.h>
#include <hashsig/shrincs.h>
#include <hashsig/state.h>

#endif // HASHSIG_HASHSIG_H
