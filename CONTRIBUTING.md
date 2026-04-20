# Contributing

Thanks for considering a contribution. hashsig is a byte-exact port of
research-grade, **unaudited** cryptography. The rules below exist because
the cost of a silent divergence between this library and the upstream
reference is very high — it breaks cross-implementation compatibility and
can be undetectable in regular use.

## Ground rules

1. **This is a port, not a rewrite.** Do not "clean up" crypto logic, rename
   domain-separation tags, change endianness, swap hash functions, add early
   returns, or refactor what looks like dead code. If the upstream does
   `SHA-256(0x00 || x || y)`, the port does the exact same thing in the
   exact same order. Cryptographic compatibility across implementations
   requires bit-identical output.
2. **Tests travel with code.** When you port a source file, port its test
   file in the same commit. Tests must pass before you move on. If a test
   relied on upstream internals, translate the fixture — never weaken the
   assertion or delete the test.
3. **UNAUDITED banner stays loud.** Every package's `doc.go` begins with
   the banner block. Every README has it at the top. Do not soften the
   wording, do not move it below the fold, do not remove it "because the
   README already says so." Template:

   ```go
   // Package xmss is UNAUDITED research-grade cryptography.
   //
   // This code is a port of an unaudited research implementation and has
   // not undergone formal security review. Do not use it to secure real
   // funds or production systems. Misuse of stateful hash-based signatures
   // (e.g. state reuse across devices) is catastrophic and silent.
   ```

4. **SHRINCS state safety is API-level, not runtime.** `StatefulKey` and
   `RestoredKey` are distinct Go types. Signing with a `RestoredKey` always
   takes the stateless path — there is no runtime `state ≠ LOST` check that
   a caller can bypass. This is stricter than the paper and intentional.
   Do not collapse the types.
5. **No silent dependency additions.** Primitives depend only on the Go
   stdlib plus `golang.org/x/crypto` where a needed hash (KMAC, cSHAKE,
   SHA-3) is missing from the stdlib. Any other third-party crypto
   dependency is a discussion, not a commit.
6. **No `math/rand` in non-test code.** `crypto/rand` only. In tests, a
   deterministic seeded reader named `deterministicReader` with an
   explanatory comment is acceptable.
7. **No struct-field reordering in serialized types.** Wire format is
   consensus-adjacent; downstream users will interop across versions.

## Port workflow

For each primitive (example: `xmss`):

1. Copy the source and its test file into `go/<primitive>/`.
2. Rewrite the package declaration to match the new directory
   (`package hashsig` → `package xmss`).
3. Rewrite cross-package imports to sibling
   `github.com/andrepatta/hashsig/go/<sibling>` imports or
   `github.com/andrepatta/hashsig/go/internal/hash`. Anything that points
   into non-primitive code (block/tx hashing, script interpreter, address
   encoding, transaction layer) does **not** belong here — stop and
   reconsider the port boundary.
4. `cd go && go build ./<primitive>/...` and fix compile errors
   **mechanically** — never by changing crypto logic.
5. `cd go && go test ./<primitive>/...` — every test must pass. A failing
   test means the port is wrong; do not skip it.
6. Add `go/<primitive>/doc.go` with: paper section reference, parameter
   set, UNAUDITED banner block.

## Test vectors

`test-vectors/*.json` is the cross-implementation contract. It is **not**
a place to paper over a failing port.

- `make vectors` regenerates vectors from the current Go implementation.
- `make check` runs the Go tests against the committed vectors
  (catches drift).
- Never regenerate vectors to make a failing test pass. If `make check`
  disagrees with `make vectors` after regeneration, something
  non-deterministic has leaked in. Find it and fix it.
- Regenerating vectors is a separate PR from code changes.

## When to stop and open an issue

- You find what looks like a bug in a primitive. **Do not fix it
  locally.** Port faithfully, add a `TODO(hashsig-review)` comment, and
  flag it in the tracker.
- The paper's pseudocode and the source implementation disagree.
- You need a new third-party dependency.
- A test is flaky. Flakiness in crypto code = undefined behaviour.
- You cannot find the source of a constant (especially a
  domain-separation tag or parameter length).
- `make check` disagrees with `make vectors` after regeneration.

## License

By contributing, you agree that your contributions will be licensed
under the MIT License (see `LICENSE`).
