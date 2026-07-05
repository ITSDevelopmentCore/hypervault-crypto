## What & why

<!-- Link the issue this implements. For non-trivial changes an issue is required first (see CONTRIBUTING.md). -->

Closes #

## Checklist

- [ ] `./gradlew build` passes locally
- [ ] New behavior covered by tests (official RFC/BIP/EIP vectors where they exist)
- [ ] No new third-party dependencies
- [ ] No I/O / networking / Android APIs introduced
- [ ] Secrets remain in zeroable `ByteArray`s; randomness via `CryptoRandom` only
- [ ] Serialized formats unchanged, or a **new** version added (never mutate existing formats)
- [ ] This is **not** a security fix (security fixes go through [SECURITY.md](../blob/main/SECURITY.md), not public PRs)
