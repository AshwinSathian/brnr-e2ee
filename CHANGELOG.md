# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow SemVer. Any wire-format or label change is a new suite id and a new major version ([SPEC §17](SPEC.md#17-versioning)).

## [Unreleased]

### Changed

- Development tooling only: vite, semver and postcss-selector-parser are updated for published advisories, and a pull request is no longer stopped by an advisory in a dev tool that it didn't bring in. Any advisory in a runtime dependency still stops it, and a release still needs a clean scan of everything.

## [2.0.0] - 2026-12-04

A new protocol, built for post-quantum confidentiality. 2.0 reads no 1.x key, state, bundle or message: apps start new conversations. **No independent security audit**, and `@noble/post-quantum` hasn't had one either.

### Breaking

- One suite, `x25519-mlkem1024-chacha20poly1305-sha256-v3`, with wire and state structs at `v: 3`. Suites v1 and v2 are removed.
- Bundles are no longer signed. The creator of a conversation makes an invite with `createInvite` (a SHA-256 commitment `c` to its bundle and a secret `psk`) and hands it to the joiner outside the server; `initiateSession` takes `commitment` and `psk` and checks the bundle against `c` (SPEC §5.3, §6.3).
- One session per conversation, for its whole life. Only the joiner founds it, the creator accepts one founding handshake, and a lost session ends the conversation (SPEC §8).
- The API is smaller: `generateIdentity`, `generatePrekey({ conversationId, prekeyId })`, `buildBundle`, `parseBundle`, `createInvite`, `verifyBundle`, `initiateSession`, `acceptSession({ ..., lookupPrekey })`, `encrypt`, `decrypt`, `inspectSession`, `parseMessage`, `safetyNumber`, `verifySafetyNumberPayload`, `buildReportDisclosure`, `verifyReportDisclosureItem`, `parseState`, `serializeState` and `canonicalJson`. The `KeyStore` is keyed by conversation and holds prekeys instead of SPKs and OTPs; `withSession` takes `(e2ee, store, conversationId, fn)`.
- 16 error codes. `E2EE_BUNDLE_SIGNATURE_INVALID`, `E2EE_DEVICE_LIST_INVALID`, `E2EE_SPK_UNKNOWN`, `E2EE_OTP_UNKNOWN` and `E2EE_SESSION_CONFLICT` are gone (SPEC §14).

### Upgrading from 1.x

- `parseState` and `parseMessage` reject 1.x states and messages with `E2EE_UNSUPPORTED_VERSION`. Delete stored 1.x sessions, SPKs, OTPs and accepted-handshake records; nothing in them is usable.
- Implement the new `KeyStore` methods: `getSession`, `putSession`, `deleteSession`, `getPrekey`, `deletePrekey` and `withLock`. `getSpk`, `getOtp`, `deleteOtp` and `hasAcceptedHandshake` are gone.
- A 1.x peer and a 2.0 peer can't talk. Ship 2.0 to every client of an app at once, then start new conversations with `createInvite`.

### Added

- A hybrid handshake: three X25519 exchanges and an ML-KEM-1024 encapsulation, plus the invite's `psk`, which is checked through `pskTag` before any ML-KEM operation (SPEC §6). Why 1024 and not 768: SPEC §3.1.
- ChaCha20-Poly1305 (IETF) with a random 12-byte nonce in the Double Ratchet (SPEC §7.4).
- Safety numbers v2, computed from the session and covering the founding handshake (SPEC §11).
- `@noble/post-quantum` 0.7.1 as a runtime dependency, pinned.
- ML-KEM conformance tests (NIST ACVP, Wycheproof, C2SP CCTV) and a differential test against `node:crypto`. The reference implementation in `scripts/ref/` uses `node:crypto` for ML-KEM too, and an interop test runs it against the library in both roles.
- 16 vector files for v3 (SPEC §19).

### Removed

- Ed25519, account identities, signed device keys, signed device lists and the device-link ceremony.
- One-time prekeys and the per-SPK handshake replay set.
- Several sessions per conversation: `sid`, retirement, eviction, recovery and refresh (`RecoveryTrackerV1` and its functions), and `handshakeDigest`.
- XChaCha20-Poly1305, and every 1.x vector.

### Specification changes made during implementation

- A prekey belongs to one conversation: `generatePrekey` records `conversationId`, and `acceptSession` treats a prekey of another conversation as unknown. The security review found that one invite's `psk` could otherwise found a session in a second conversation.
- Wire text is capped at `MAX_WIRE_BYTES` before `JSON.parse`.
- Safety numbers hash the founding handshake into the initiator's half.
- An error on an incoming message drops that message; only local events end a conversation (SPEC §8).
- When the header's `pn` is more than `MAX_SKIP` past the receiving chain, the old chain is abandoned instead of failing the message (SPEC §7.7 step 4).

## [1.1.0] - 2026-11-02

The first public release, and the first on npm. Before publishing, the library went through an adversarial review: six attack passes, one per part of the protocol, each trying to break it with working exploit tests. This release fixes what they found. Every exploit is kept in `test/security/` as a regression test. The 1.0.0 vectors are unchanged, byte for byte.

### Security

- **v1 allowed an unknown-key-share.** Nothing proves that whoever signs a bundle holds its box key, and v1 binds only box keys. So Eve could publish a bundle with her own id and signing key around Bob's box key and prekey: Alice would think she was talking to Eve while Bob read her messages, or Bob would put Alice's messages down to Eve. The new suite `x25519-xchacha20poly1305-sha256-v2` binds both devices' id, signing key and box key into the X3DH KDF, the handshake, the message key and the AD, and `acceptSession` checks a new `expectedPeerSignPk` pin. New SPKs list v2 first, and a conversation that reaches v2 never goes back to v1. v1 stays for 1.0 peers, so a first contact can still be v1; SPEC §6.5 and §19 item 17 say how to turn it off.
- **Post-compromise security held only for the active session.** Someone with a stolen copy of a device's state could forge a message on an idle older session, kept for up to 30 days, make it active again, and read what the device sent next. Older sessions are now retired once the peer confirms the active one. A retired session never becomes active again, still decrypts for 48 hours for messages in flight, and is then deleted. Which sessions count as older follows the order they were created in, not their timestamps, so correcting a fast clock can't stop a retirement (SPEC §8.1).
- **A server could crash clients with an oversized device list.** About 900 KB of JSON made validation allocate around 560 MB before the 64-device cap was checked. Every array in wire and state structs is now bounded, and caps are checked before the entries are parsed. Base64url and ciphertext lengths are checked before decoding (SPEC §4.1, §4.7, §9.2).
- **The recovery limit was 4 per 24 hours, not 3.** Refreshes, which an unauthenticated `E2EE_SKIP_TOO_LARGE` can trigger, weren't counted. They now share the limit, and the recovery tracker remembers the latest time it has seen, so stepping the clock back can't reset the limit (SPEC §8.4).
- X25519 public keys must be canonical, and parsers accept only plain objects, nested ones included (SPEC §4.2, §4.8).
- `createE2ee` refuses the test RNGs from `brnr-e2ee/testing` unless you pass `dangerouslyAllowTestRng: true`, and fails if the RNG returns the same seed twice in a row (SPEC §15).
- zod 4.6.5 → 4.6.6, for [GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5).

### Added

- Suite `x25519-xchacha20poly1305-sha256-v2`, with its vectors. The v2 AD carries `recipientDeviceId`.
- `LIMITS.RETIRED_SESSION_TTL_MS` (48 hours) and `LIMITS.MAX_PENDING_RECORDS` (256). Both bound local state only, so they aren't suite changes.
- Optional `retiredAt` on each session in the state, reported by `inspectSession`, and optional `seenAt` on the recovery tracker. States and trackers written by 1.0.0 still parse.
- An API reference, built with TypeDoc and published to GitHub Pages.
- CI on every push and pull request, including Node 22.12, 22 and 24, `publint` and Are the Types Wrong. CONTRIBUTING.md, a code of conduct, issue forms, OpenSSF Scorecard and Dependabot.

### Changed

- **Upgrading:** pass `expectedPeerSignPk` to `acceptSession`, taken from the same verified bundle or device-list entry as `expectedPeerBoxPk`. A v2 founding message without it fails with `E2EE_INVALID_INPUT`, and a 1.1.0 peer sends v2 by default. Build the AD with `recipientDeviceId` when the state's suite is v2; the README's quick start shows how.
- The package is now `brnr-e2ee` (it was `@brnr/e2ee`), under the MIT licence; 1.0.0 was proprietary.
- Releases are published from GitHub Actions through npm trusted publishing, with a provenance attestation. The SSH-signed manifest and the vendored tarball are retired.
- `isE2eeError` also recognises errors thrown by the other build of the package (ESM or CommonJS).

## [1.0.0] - 2026-10-22

First release. Suite `x25519-xchacha20poly1305-sha256-v1`, wire `v: 2`. **No independent security audit.** Released privately as `@brnr/e2ee`, as a signed tarball; it was never on npm.

### Added

- X3DH (3-DH and 4-DH), the Double Ratchet with XChaCha20-Poly1305, padding buckets and AD binding (SPEC §6, §7).
- Sesame-style sessions: up to three per peer device, routing by `sid`, activation on receive, eviction, pruning and re-stamping; strict versioned state (SPEC §8, §9).
- `withSession` and the `KeyStore` contract with crash-safe OTP deletion and the per-SPK handshake replay set (SPEC §8.5, §8.6, §10).
- Recovery tracker with rate limits and a refresh limit (SPEC §8.4).
- Signed device bundles and device lists, safety numbers, the device-link ceremony and report disclosure (SPEC §5, §12-§14).
- Typed errors from a closed union of 19 codes (SPEC §16).
- Deterministic vectors (`vectors/*.json`), an independent reference implementation used to check them, known-answer and Wycheproof tests, a fast-check command model, fuzzing, a counted-operation benchmark and mutation testing.

### Specification changes made during implementation

SPEC.md §20 records the design decisions made while this version was implemented.
