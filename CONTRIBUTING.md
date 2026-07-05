# Contributing to hypervault-crypto

Thanks for your interest! This is a security-critical library, so the process
is deliberately conservative.

## Ground rules

These are hard constraints; PRs that violate them will be declined regardless
of quality:

1. **No new third-party dependencies.** Bouncy Castle is the only allowed
   runtime dependency (ADR-001). If something can't be built on top of it or
   the JDK, it doesn't belong here.
2. **No hand-rolled cryptographic primitives.** This library composes
   primitives; it never implements them. (Encodings such as Base58/Bech32 and
   deterministic constructions defined by a public spec, e.g. RLP, are fine.)
3. **No I/O, no networking, no Android APIs.** Pure JVM Kotlin operating on
   caller-provided byte arrays only.
4. **Secrets stay in zeroable `ByteArray`s** — never `String`, never copied
   into collections that can't be wiped.
5. **All randomness via `CryptoRandom`** (`SecureRandom`) — no `Math.random`,
   no seeded PRNGs outside tests.
6. **Versioned formats are append-only.** Never change the meaning of existing
   bytes in HV1/HVS1 or other serialized formats; add a new version instead.

## Before you open a PR

- **Open an issue first** for anything beyond a trivial fix, especially
  format or API changes. Design discussion happens in the issue, not the PR.
- **Found a security bug?** Do **not** open an issue or PR — see
  [SECURITY.md](SECURITY.md).

## Pull request checklist

- `./gradlew build` passes (compiles + all tests green).
- New behavior is covered by tests. For anything specified by an RFC/BIP/EIP,
  include official test vectors when they exist.
- Public API has KDoc explaining contracts (input constraints, ownership of
  passed-in arrays, who zeroes what).
- The change is minimal and focused — one logical change per PR.
- Commits are signed off by you (you certify the
  [Developer Certificate of Origin](https://developercertificate.org/)).

## Code style

Standard Kotlin style (the codebase follows the default IntelliJ/ktlint
conventions). Match the surrounding code; avoid drive-by reformatting.

## Licensing of contributions

By submitting a contribution you agree that it is licensed under the
[Apache License 2.0](LICENSE), per section 5 of the license.
