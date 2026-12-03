# Post-quantum migration: research and recommendation

> 2026-12-04: `SPEC-2.0.md` has since been merged into [`SPEC.md`](../../SPEC.md) and deleted. Its section numbers are unchanged, so the citations below still point at the right sections of SPEC.md.

Status: plan, 2026-12-03, after an adversarial review. Nothing here is implemented. Section numbers (§) refer to SPEC.md, and `../brnr` is the BRNR app monorepo.

**How to read this document.** "Final plan" and "Adversarial review" are the decisions. Everything after them is the research and design history that led there. Where the history disagrees with the final plan, the final plan wins.

## Final plan

### Specification

**The normative protocol for 2.0 is [`SPEC-2.0.md`](../../SPEC-2.0.md).** Where this plan and the spec disagree, the spec wins. While writing it, the spec went further than this plan in four places:

1. **Ed25519 is removed entirely,** and with it the bundle signatures, the device lists, the link ceremony and account keys. The invite commitment `c` and `psk` now carry all authentication, and BRNR never used the multi-device features.
2. **The prekey is deleted as soon as the session is durable,** not when the chat ends. The responder accepts exactly one founding handshake.
3. **`sid` and `handshakeDigest` are gone,** and so is the device-level replay set. With one session, a resent founding handshake is matched against `state.founding`.
4. **Safety numbers come from the state** (`safetyNumber(state)`). The responder's number covers its prekey and the ML-KEM key.

### Build order

The owner dropped the device check and the external audit on 2026-12-03. Both are recorded as accepted risks in SPEC-2.0 §18. The order is now:

1. **brnr-e2ee 2.0.0,** implementing SPEC-2.0. A prompt for that session is in `docs/research/reimplementation-prompt.md`.
2. **BRNR web:** the invite flow, key timing and deletion; see "Web".
3. **BRNR server,** where needed: caps, the OTP path, and bundle lifetime; see "Server".
4. **BRNR mobile:** Expo SDK 54 → 58 (forced: SDK 54 is the last with the legacy architecture), then the same integration as web.

### Package (brnr-e2ee 2.0.0)

1. **One suite: `x25519-mlkem1024-chacha20poly1305-sha256-v3`** (ML-KEM-768 until 2026-12-03; see "Amendment: ML-KEM-1024"). v1 and v2 are deleted, with their caveats (THREATMODEL items 21-22, §19 item 17).
2. **Handshake: hybrid PQXDH against the creator's per-chat prekey.**
   - `ikm = 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ SS_kem ‖ psk`.
   - `info` binds both identities (as v2 does), plus `SHA-256(ek)` and `SHA-256(ct)`.
   - Store ML-KEM private keys as 64-byte seeds. Store the 1,568-byte public key as public data, outside the secret store.
3. **The invite carries two values, and the library checks both.**
   - `c`: a commitment to the creator's identity and per-chat prekey. The joiner refuses any bundle that doesn't match it.
   - `psk`: a 32-byte random secret mixed into the handshake. A founding message from anyone without the link fails at the AEAD.
   - The library exports helpers to make and verify both.
   - Effect: the creator is authenticated to the joiner by `c`, and the joiner to the creator by `psk`. Both hold against a quantum attacker who isn't a link-holder, with no PQ signatures. Neither holds against whoever serves the web app's JavaScript (see "Claims").
4. **One session per chat, with fixed roles, and no re-initiation.**
   - The joiner initiates exactly once. The creator only ever responds. The library enforces both in the state, not in app code.
   - If a session breaks (lost state, storage cleared, a crash before a commit), the chat ends, and the UI offers a new link.
   - This deletes Sesame's multi-session state, retirement, recovery and refresh (§8.1-8.4, `recovery.ts`), and simultaneous-initiation handling.
   - Chats live at most a day, so a new link costs the user little. Keeping re-initiation would let a quantum attacker pose as the joiner (Adversarial review, finding 1), and the creator-side recovery has no safe path (finding 6).
   - **Confirmed by the owner on 2026-12-03.**
5. **AEAD: ChaCha20-Poly1305 (IETF) with a random 12-byte nonce.**
   - The message key is unique per message, so a random 96-bit nonce is safe.
   - Even if state is rolled back, a nonce doesn't repeat. The derived-nonce idea from "Stack options" is rejected.
   - It saves 12 bytes per message, and the AEAD is native everywhere if a native provider is ever needed.
6. **Safety numbers v2 cover the whole identity** (SPEC-2.0 §11 computes them from the state), including `SHA-256(kemPk)`. Today they cover only the signing key (`brnr-contracts/src/e2ee/session.ts:414-423`).
7. **Wire cap 16,384.** The founding message is about 14.3 KB with ML-KEM-1024; this is an estimate, and the vector gives the exact figure.
8. **Primitives:** noble everywhere, `@noble/post-quantum` 0.7.1 pinned exactly.
   - Add a native provider only if real users report slow chat setup on low-end phones (the device check was dropped).
   - If one is added, a differential test must feed both providers the same invalid keys, small-order points and bad signatures. Otherwise web and mobile could accept different inputs.
   - Vectors that need fixed encapsulation randomness run under noble only.
9. **Verification:** ACVP, Wycheproof and C2SP CCTV ML-KEM vectors in CI, and `scripts/ref/` v3 on `node:crypto` ML-KEM. A ProVerif model of the handshake is optional for 2.0. The external audit is dropped by the owner; see SPEC-2.0 §18.

### Web

- **Parse the invite fields explicitly.** `parseInvite` splits on the last `.` (`brnr-web/src/lib/chatCode.ts:21-27`), so new fields would break it.
- **Persist `c` and `psk` in the seat record** when joining. `JoinPage` drops the hash immediately (`JoinPage.tsx:28-30`).
- **Generate the per-chat prekey and `psk` before the link is shown.** Today the SPK is created lazily, after `createChat` (`index.ts:420-425`, `CodeCard.tsx:53`).
- **Never rotate a chat's prekey during the chat.**
- **Typed 12-character codes carry no `c` or `psk`.** Either refuse them in 2.0 (recommended), or show "creator not verified" and keep them out of every claim.
- **Delete a chat's keys when its timer ends,** not only when `sweepEndedChats` next runs (`index.ts:356-369`). A browser that never reopens BRNR otherwise keeps them.
- **No WebAssembly,** so the CSP stays as it is.

### Server

- Raise `MAX_E2EE_BODY_BYTES` to the library cap, and update its test.
- Delete the OTP pool, its DTO, publish limits and watermarks.
- Keep the creator's bundle for the life of the chat, or have the creator republish it. The 30-minute TTL is too short for a one-day invite.
- Drop any recovery or refresh plumbing. No stack change.

### Mobile

- Expo SDK 58: the New Architecture and Hermes V1.
- The secret store holds seeds only, because the 2,048-byte SecureStore cap won't fit an SPK record that carries `kemPk`.
- Native ML-KEM only if chat setup proves slow in practice.

### Claims

**Supported:** "Every chat is protected by X25519 and ML-KEM (NIST FIPS 203) together, so messages recorded today stay private against a future quantum computer."

**Not supported:**

- that the link proves identity against a quantum attacker, as a marketing line. It holds only for links (not typed codes), and on web only if the served JavaScript is honest;
- "quantum-proof", "unbreakable", or any claim of an audit;
- anything about the Riemann Hypothesis.

## Amendment: ML-KEM-1024 (2026-12-03)

The owner moved the suite from ML-KEM-768 to ML-KEM-1024 after Anthropic's 2026-11-30 lattice papers. SPEC-2.0 §3.1 has the reasoning; in short:

- The papers give a quantum attack on structured lattices that the authors, the Cryptography Incident Review Group and Trail of Bits all call impractical at ML-KEM sizes. They are a reason for margin, not a break.
- 2.0 has no way to change the KEM inside a suite, so margin is cheapest before the first release.
- Re-measured on the same machine (M4 Pro, Node 24.19, noble 0.7.1), per operation, keygen / encaps / decaps: ML-KEM-768 0.24 / 0.24 / 0.26 ms with the JIT, 9.4 / 10.1 / 12.6 ms `--jitless`; ML-KEM-1024 0.22 / 0.32 / 0.31 ms with the JIT, 15.3 / 15.7 / 18.7 ms `--jitless`. That matches the "Measurements" table below within noise.
- Consequences: the low-end Hermes estimate becomes 75-180 ms per operation, whose upper end passes the 150 ms decision rule of the dropped device check; a bundle grows by about 0.5 KB and the founding message by about 0.6 KB (about 14.3 KB, under the 16,384 cap); the pending-phase overhead per message becomes about 2.3 KB; the prekey and the mobile secret-store budget are unchanged (64-byte seed).
- For BRNR (next session): the server cap and the bundle storage must allow the larger `kemEk`; nothing else in "Web", "Server" or "Mobile" changes.

## Measurement and audit: how

### Device check (dropped by the owner on 2026-12-03; kept for reference)

- **Device:**
  - Buy one low-end Android phone with a Cortex-A53 or A55 CPU, such as an Android Go-class phone. Check the CPU on the spec sheet before buying.
  - Or rent real devices on Firebase Test Lab, AWS Device Farm or BrowserStack. Check their current pricing and free tiers.
  - A phone you own is better for repeat runs.
- **App:** a throwaway Expo SDK 58 app, separate from `brnr-mobile`.
  - It uses the `getRandomValues` polyfill from `brnr-mobile/src/crypto/e2ee/prng.ts`.
  - On launch it runs the ML-KEM, X25519 and Ed25519 parts of `pq-bench.mjs`, plus a 1.x `initiateSession`, `acceptSession` and round trip.
  - It logs the median and p95 of 20 runs after 3 warm-up runs, to logcat and to the screen.
  - Build it as a **release** APK, so Hermes runs bytecode with no debugger. Use `eas build -p android --profile preview`, or `npx expo run:android --variant release`.
  - On a device farm, a Robo test that only launches the app is enough. Read the numbers from logcat.
- **Conditions:** charged above 50%, power saving off, the phone at room temperature, and the same run repeated 3 times.
- **Also measure the web path on the same phone,** in Chrome with the BRNR web app. Its JIT should make it fast; confirm that rather than assume it.
- **Low-end PC:** a real old laptop if one is available. Otherwise use Chrome DevTools with 6× CPU throttling, which is a rough stand-in only.
- **Decision rule:** keep noble if ML-KEM-768 is ≤ 150 ms per operation, X25519 ≤ 20 ms, and a round trip ≤ 50 ms. Otherwise go native for whichever is slow.

### Formal model

Write a ProVerif model of the 2.0 handshake and ratchet start. Model the quantum attacker as an oracle that reveals every X25519 and Ed25519 private key at any time; ML-KEM and the hashes stay sound.

Prove:

1. message secrecy against that attacker for any session whose recording happened before the reveal;
2. that the joiner gets the creator's keys exactly when its link matches;
3. that the creator accepts only a founding message from a holder of `psk`.

Keep the model in the repo and run it in CI, as Signal does for SPQR. The model goes into the audit package.

### Audit (dropped by the owner on 2026-12-03; kept for reference)

Do it in two rounds, because design mistakes cost the most to fix late:

1. **Design review, before implementation.**
   - A short engagement on SPEC v3, THREATMODEL, the formal model and this plan.
   - It is the cheapest round and catches the costliest mistakes.
2. **Implementation audit, at the 2.0 code freeze.**
   - Scope: `brnr-e2ee` 2.0, the `@noble/post-quantum` ML-KEM module at the pinned version (it has never been independently audited), `brnr-contracts/src/e2ee/`, and the web key storage and deletion.
   - Freeze one commit, and hand over the SPEC, vectors, model, threat model and a list of known accepted risks.
   - Publish the report, and fix or record every finding.

**Who:**

- applied-crypto firms that review messaging protocols, such as Trail of Bits, NCC Group (Cryptography Services), Cure53, Quarkslab, Least Authority, X41 D-Sec, Radically Open Security and Symbolic Software;
- ask two or three of them for quotes on both rounds;
- these firms usually price by person-week.

**Free audit programmes worth checking:**

- the Open Technology Fund's Security Lab, for internet-freedom tools;
- NLnet / NGI Zero, which covers audits for projects it funds.

brnr-e2ee is MIT-licensed, which helps. Eligibility for a commercial app is not confirmed; check before counting on either.

## Adversarial review (2026-12-03)

A reviewer with no part in this plan checked it against the code of both repos. The findings, and what the plan now does:

| #   | Finding                                                                                                                                                               | Disposition                                                                                                               |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| 1   | In-chat re-initiation lets a quantum attacker who derives the joiner's X25519 key pose as the joiner. Safety numbers don't catch it, because they cover only `signPk` | Re-initiation removed (Package 4); `psk` in every handshake (Package 3)                                                   |
| 2   | Deriving the nonce from the message key turns a state rollback into nonce reuse, which leaks plaintext XOR and allows forgery                                         | Random 12-byte nonce (Package 5)                                                                                          |
| 3   | The invite parser breaks on new fields; typed codes skip the commitment; `c` is never persisted                                                                       | Web items 1, 2 and 5                                                                                                      |
| 4   | "The link proves who made the chat" is overclaimed: on web, the operator serves the code that reads the fragment                                                      | Claim narrowed (Claims)                                                                                                   |
| 5   | "Deleted within a day" is false: deletion runs only when BRNR next runs                                                                                               | Deletion on the chat timer (Web 6); claims don't promise it                                                               |
| 6   | The creator has no safe way to recover under joiner-only initiation                                                                                                   | Re-initiation removed: a broken chat ends                                                                                 |
| 7   | The SecureStore cap overflows if `kemPk` sits in the SPK secret                                                                                                       | Public key stored outside the secret store (Package 2, Mobile)                                                            |
| 8   | "ML-KEM once per chat" ignores reloads; `--jitless` V8 is not Hermes; the benchmark was in a temporary folder                                                         | Benchmark committed (`docs/research/pq-bench.mjs`); a device check was planned, then dropped by the owner (accepted risk) |
| 9   | The mobile stack advice contradicts itself; a second provider can't run the RNG-tape vectors and can disagree on invalid inputs                                       | noble everywhere; native only on evidence, with a differential test (Package 8)                                           |
| 10  | The per-chat prekey is created after the link; SPK rotation would invalidate shared links                                                                             | Web items 3 and 4                                                                                                         |

The author added three of the decisions above: the random nonce (reached separately from finding 2), the `psk`, and the early device check.

## What "beyond Signal" means today

Signal is the bar to beat, and it is a moving one:

|                               | Signal (libsignal, Dec 2026)                                                                      | Apple PQ3                                          | brnr-e2ee 1.1       |
| ----------------------------- | ------------------------------------------------------------------------------------------------- | -------------------------------------------------- | ------------------- |
| Initial key agreement         | PQXDH: X25519 + round-3 Kyber1024. ML-KEM-1024 exists only behind a feature flag                  | P-256 + Kyber-1024                                 | X3DH, X25519 only   |
| PQ re-keying inside a session | SPQR (ML-KEM-768 Braid, erasure-coded across messages), required on new sessions since April 2026 | Kyber-768 re-key about every 50 messages or 7 days | none                |
| Authentication                | Classical (XEdDSA)                                                                                | Classical (ECDSA P-256)                            | Classical (Ed25519) |

Sources: Signal PQXDH spec rev 3, DR spec rev 4 (local copy in `docs/specs/dr.html.txt`, §5-6), libsignal `rust/protocol/src/{pqxdh,kem}.rs`, Apple security blog 2024-02-21.

Nobody ships PQ authentication. Recording traffic today lets an attacker decrypt it later, but forging authentication needs a quantum computer at the moment of the attack. Stages 1 and 2 bring this library level with Signal on confidentiality, with healing that is coarser than SPQR's. "Beyond Signal" in practice means doing the stage 3 groundwork before anyone else needs it, and avoiding the mistakes Signal made in public (listed in "Attacks").

## Stage 1: suite v3, hybrid PQXDH

### Why this alone protects whole sessions

The root key chain starts from `SK` (§7.2), and every DH ratchet step derives the next root key as `HKDF(salt = RK, ikm = DH)` (§7.1). A passive quantum attacker can compute every DH output but not the first `RK`, which now depends on the ML-KEM secret. So recorded v3 sessions stay confidential for their whole life, not only the first message. Stage 1 does not cover a device whose state is stolen: from that point on, a quantum attacker can follow the DH ratchet. Stage 2 addresses that case.

### Design

- **Suite id:** `x25519-mlkem768-xchacha20poly1305-sha256-v3`, with new labels under `e2ee/s3/`. §18 already treats this as a minor release.
- **KEM: ML-KEM-768**, not 1024.
  - 768 is what X-Wing, the MLS PQ suites, TLS hybrids and Signal's own SPQR use.
  - Signal's PQXDH uses 1024 (pk and ct are both 1,568 bytes). It costs about 900 extra bytes per handshake and 384 per prekey. The extra margin matters only for NSS work under CNSA 2.0.
  - Switch to 1024 if a customer needs CNSA 2.0.
- **Prekeys:**
  - A v3 signed prekey carries both the X25519 key and an ML-KEM encapsulation key under **one** signature. They rotate together and share one `spkId`, so the per-SPK replay set (§8.6) covers v3 unchanged.
  - The ML-KEM half is the "last-resort" PQ key.
  - PQ one-time prekeys are optional, separate, and **each one is signed**, under a label different from the SPK label.
- **KDF:**
  ```
  ikm  = 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS_kem
  info = "e2ee/s3/x3dh" ‖ id(A) ‖ id(B) ‖ u8(kind) ‖ u32be(pqKeyId) ‖ SHA-256(ek) ‖ SHA-256(ct)
  ```
  `kind` says whether the ML-KEM key was the last-resort or a one-time key. Everything else is the v2 construction.
- **Handshake:** adds `kemCt`, plus `pqOtpId` when a PQ one-time prekey was used. `hsDigest` and `sid` cover it automatically, because they hash the whole handshake.
- **Private keys:** store the 64-byte `(d, z)` seed, never the 2,400-byte expanded key. Re-expand the seed when loading (keygen, about 0.2 ms on desktop). `lookupSpk` cross-checks `pk == keygen(seed).pk`, as it already does for X25519 (§6.4 step 6).
- **Session state:** unchanged. KEM keys are used only during the handshake. The state's `suite` field gains a value; nothing else changes.
- **Wire cap:**
  - The largest v2 founding message is 12,142 bytes (`vectors/wire-size-v2.json`).
  - A base64url ML-KEM-768 ciphertext adds about 1,450 bytes, so the largest v3 founding message is roughly 13,650 bytes. That is above `MAX_WIRE_BYTES` (12,288).
  - v3 needs its own cap, for example 16,384.
  - Consumers' server caps (§19 item 9) must be raised **before** any client sends v3.
  - The 13,650 figure is an estimate; the new vector will give the exact number.
- **Bandwidth:**
  - A pending initiator attaches the founding handshake to every message until the peer replies (§8.1, D3). Under v3 that is about 1.5 KB extra per message while pending.
  - Bundles grow by about 1.6 KB for the ML-KEM last-resort key, and by about 1.7 KB more when a PQ one-time key is included.
  - 100 PQ one-time prekeys cost about 170 KB of server storage per device.

### The dependency

Use `@noble/post-quantum` 0.7.1, pinned exactly.

- Its dependencies are exactly the noble 2.4.0 packages already pinned here, so it adds no new third-party code.
- It runs on Node 22, browsers and Hermes from one codebase.
- It is about 7 KB gzipped for `ml_kem768`.
- `keygen(seed)` takes the FIPS 203 seed.
- `encapsulate(pk, m)` accepts injected randomness, so the RNG tapes (§15) keep working.
- `encapsulate` runs the FIPS 203 modulus check on the public key.

Alternatives rejected:

- **Native WebCrypto ML-KEM:** not in Node 22, Safari, Firefox or Hermes.
- **libsignal-client:** AGPL, a native addon, and "unsupported outside Signal".
- **liboqs WASM:** about 17 MB.
- **dajiaji `mlkem`:** unaudited and no better.

Risks accepted with it:

- **No independent audit.** It has a self-audit (0.6.1) and an ACVP reproducibility study, which is not an audit.
- **No constant-time claim.** Reading the code:
  - the implicit-rejection select (`isValid ? Khat : Kbar`) is a secret-dependent branch;
  - message decoding divides secret values in floating point. KyberSlash used integer division, so it does not apply directly, but FP timing on low-end ARM is unknown;
  - `%` on the Hermes interpreter has not been studied.
- **Hermes performance is unmeasured.** A `--jitless` run on an M4 Pro gives about 10 ms per operation. Low-end Android could plausibly be 50-150 ms; that is a guess.

**Why the unaudited risk is bounded.** In a hybrid, a broken ML-KEM implementation cannot make a session weaker than today's v2. The DH terms still carry the classical security. The worst cases are:

- losing PQ protection, for example through a side channel that leaks a PQ prekey;
- a denial of service, through an exception on malformed input. Wrap every call and map it to typed errors (§16).

That is the reason to ship hybrid, and the reason pure ML-KEM is not an option here.

**Independent cross-check.** `scripts/ref/` can implement v3 with `node:crypto` ML-KEM (OpenSSL 3.5, Node ≥ 24.7; CI runs 24.19). That is a second ML-KEM implementation from a different code base checking the vectors, which is stronger than the current reference check, where both sides share noble. Also run NIST ACVP, Wycheproof (`mlkem_768_*`) and C2SP CCTV ML-KEM edge cases against the pinned version in CI.

## Stage 2: scheduled PQ re-initiation

Signal's DR spec §8.11 states the real motivation for PQ ratcheting: an attacker who **steals device state today**, records traffic, and waits for a quantum computer. Under stage 1, that attacker follows the DH ratchet forever. SPQR exists so that sessions heal anyway.

This library already has most of a coarse-grained answer:

- `initiateSession({ existing })` starts a fresh session inside a live conversation.
- Retirement (§8.1) makes sure the old session can never be reactivated once the peer confirms the new one.
- `refreshDecision` limits how often re-initiation can happen.

Add one refresh trigger: "the active session is older than `PQ_REFRESH_INTERVAL`" (for example 7 days, the same as Apple's upper bound). Each refresh founds a new session on a fresh ML-KEM encapsulation, and from then on the old stolen state is useless.

Where it heals, and where it doesn't:

- **Heals** when the new session uses a PQ key the attacker never held. That covers a refresh started by either side towards an uncompromised peer, a PQ one-time prekey generated after the theft, or an SPK rotated after the theft.
- **Doesn't heal yet** when the compromised device is the responder and a colluding server serves only its last-resort key, which was stolen. Healing then waits for that device's next SPK rotation. So SPK rotation interval + refresh interval is the worst-case window, and both sides should refresh.
- **Costs:**
  - a bundle fetch per refresh;
  - prekey consumption;
  - about 1.5 KB per pending message;
  - a share of the existing 3-per-day re-initiation window, which a hostile server can already use up (THREATMODEL item 2).

Compared with the alternatives:

|                                      | Heal granularity                                | Wire cost                                     | New state / code                                                                                | Verification status                                                                                                                                                                                  |
| ------------------------------------ | ----------------------------------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scheduled re-initiation (this stage) | refresh interval (days)                         | ~3 KB per refresh                             | one trigger, one constant                                                                       | reuses tested paths                                                                                                                                                                                  |
| PQ3-style KEM re-key in-session      | every N messages                                | ~2.3 KB per epoch, in occasional big messages | KEM seed + pending ek in state, new header fields, out-of-order interaction with the DH ratchet | Tamarin and game-based proofs for Apple's design only                                                                                                                                                |
| SPQR port                            | ~2 epochs of steady traffic, about 40 B/message | small, constant                               | Braid state machine, Reed-Solomon over GF(2^16), epochs, chain changes                          | ProVerif covers 4 epochs; message-key ratchet, chunking and negotiation unverified; no TypeScript implementation exists; the Rust is AGPL, so it would have to be a clean-room rewrite from the spec |

Re-initiation is the cheapest of the three by a wide margin. Move to the second or third column only if days-long healing is unacceptable.

## Stage 3: PQ authentication (plan now, build later)

**Swapping signatures does not give PQ authentication.** In X3DH the signatures only vouch for keys: the device box key, the signed prekeys and the device list. The two parties authenticate each other implicitly, through DH1 and DH2, which use their X25519 identity keys. An active quantum attacker computes the X25519 identity private key from its public key and passes as that party, whatever signs the bundle. Real PQ authentication needs KEM-based authentication:

- **Responder to initiator:** the initiator also encapsulates to the responder's long-term ML-KEM identity key, and mixes that secret into `SK`. Only the real responder can decapsulate. Cost: one more ciphertext (1,568 bytes) per handshake. The identity KEM key itself must be authentic, which means a hybrid signature or a safety number that covers it.
- **Initiator to responder:** this is the open problem. The responder cannot encapsulate to the initiator before the first message arrives. The options are a non-deniable ML-DSA signature on the handshake (3,309 bytes), or a KEM step in the responder's first reply, which leaves the initiator's first messages classically authenticated. Published designs (K-Waay, USENIX Security 2024; Niot, ePrint 2025/853) are unproven in deployment.

This is where "beyond Signal" is real, and also where a homemade design is most likely to be wrong. Build it only with a ProVerif or Tamarin model and an outside review.

**Why not now:**

- ML-DSA-65 is 1,952-byte keys and 3,309-byte signatures.
- noble discloses that its ML-DSA signing is not constant-time.
- FN-DSA (FIPS 206) still has no public draft.
- Signatures may hurt deniability.
- Forgery needs a quantum computer that exists at the time of the attack.

**Why plan now:** identity changes are the slowest migration in a messaging system. They touch:

- **Safety numbers.** Every user would re-verify. `SAFETY_NUMBER_VERSION` exists for this.
- **Device lists.** 64 devices × 1,952-byte ML-DSA keys is about 125 KB per list. Lists would have to carry key hashes, not keys.
- **The device-link ceremony (§13).** It seals the account private key under X25519 only. That is harmless today: a quantum attacker who records it gets an Ed25519 key they could compute from the public key anyway. Once the account key has an ML-DSA half, a recorded link transcript would leak it. **The link seal must become hybrid before any ML-DSA account key is linked.**

**Triggers to start building:**

- FIPS 206 is published and noble ships FN-DSA;
- or a credible CRQC estimate moves inside about 7 years;
- or 2028 arrives, whichever comes first.

NIST IR 8547 (final, 2026-10-27) deprecates Ed25519 and X25519 after 2030 and disallows them after 2035. It allows hybrids.

## Attacks and failure modes, and the answer to each

1. **Downgrade to harvest.** An active, classical attacker today makes a new conversation classical, so a future quantum computer can read it. Signal allowed this until June 2025, through a server stripping the PQ prekey. **Answer for 2.0:** there is no classical suite, so there is nothing to downgrade to. If a classical suite is ever added back, it reopens this gap, as v1 did after v2 shipped (THREATMODEL item 21).
2. **Substituted PQ key.** A server that replaces an unsigned PQ prekey holds its private key, so that session silently loses PQ protection. Today's X25519 one-time prekeys are unsigned, which only allows denial of service (§5.4). **That rule must not carry over: every PQ key is signed.**
3. **KEM re-encapsulation and binding.** The formal analysis of PQXDH (Bhargavan et al., USENIX Security 2024) showed that a KEM that does not bind its public key lets one compromised PQ prekey affect another. With expanded decapsulation keys, ML-KEM loses its MAL-BIND properties (Schmieg 2024). **Answer:** store seeds, and put `SHA-256(ek)` and `SHA-256(ct)` into the KDF `info`. This costs nothing and removes the dependence on how ML-KEM binding is analysed, where published sources disagree.
4. **Last-resort and one-time PQ keys confused.** This was another finding of the same analysis: an initiator could not tell which kind of key it got. **Answer:** distinct signature labels, and `kind` in the KDF.
5. **Implicit rejection.** ML-KEM decapsulation never fails; a bad ciphertext gives a random key. **Answer:** none needed. The wrong `SK` surfaces as `E2EE_DECRYPT_FAILED` at the AEAD, the same code as any other bad message. Don't add a separate "KEM failed" error; it would be an oracle.
6. **Invalid encapsulation keys.** libsignal only added the FIPS 203 modulus check on 2026-11-24. noble runs it in `encapsulate`. **Answer:** keep a Wycheproof vector for it in CI, so a regression in noble is caught here.
7. **PQ prekey exhaustion.** Draining PQ one-time keys falls back to the last-resort key. Sessions stay PQ-confidential; only the one-time forward secrecy of the PQ part is lost. Same trade-off as X3DH today.
8. **Size-based fingerprinting.** Founding messages and refreshes become recognisable by their size. The server already sees handshakes (THREATMODEL item 9), so nothing new is exposed.
9. **Timing attacks on noble.** Local, high-resolution timing attacks are already out of scope (THREATMODEL). Record that the ML-KEM code makes no constant-time claim (item 16 analogue).

## What this would change in the repo

- `src/primitives.ts`: `mlKem768Keygen(seed)`, `encapsulate(ek, m)` and `decapsulate(seed, ct)`, behind the same single-import rule. Add `kem` counters to `ops`.
- `src/constants.ts`: the v3 suite, labels, and a per-suite `MAX_WIRE_BYTES`.
- `schemas.ts` and `types.ts`: the v3 SPK and bundle shapes, PQ one-time prekeys, and the v3 handshake.
- `x3dh.ts`: the v3 KDF.
- `keys.ts`: PQ prekey generation. RNG draws gain `kem-seed` (64) and `encaps` (32) (§15).
- `KeyStore`: lookup for PQ one-time prekeys, plus deletion of used PQ one-time keys alongside `pendingOtpDeletes` (§8.5).
- SPEC: §3, §5, §6, §15, §17 (the counted budget gains one encapsulation or one decapsulation per handshake), §18 and §19. THREATMODEL item 15 is rewritten.
- Vectors: `x3dh-v3.json`, `wire-size-v3.json`, `suite-upgrade-v3.json`, and a `scripts/ref/` v3 built on `node:crypto`.

## Optimised 2.0 design (history; superseded in part by "Final plan")

Constraints from the owner (2026-12-03):

- a consumer product;
- low-end phones and PCs;
- every step feels instant;
- low server cost;
- the apps can be reworked, with no compatibility to keep.

Facts from `../brnr`:

- 1:1 chats that last at most a day;
- the invite is `/c#<code>.<ttl>`, and the browser never sends the fragment to the server;
- bundles are stored per chat (`prekey:{chat}:{pid}`, 30-minute TTL);
- one-time prekeys sit in a Redis pool per chat participant;
- peers are pinned on first use (`nextChatPin`);
- today whoever sends first initiates.

### Measurements

Measured on an Apple M4 Pro with Node 24.19 and noble 0.7.1 / 2.4.0, averaged per operation (`docs/research/pq-bench.mjs`):

- **JIT:** V8 with its JIT. This stands in for any PC browser.
- **No-JIT:** `--jitless`. This is the closest available stand-in for Hermes, which interprets bytecode.

| Operation                                                            | JIT                   | No-JIT                |
| -------------------------------------------------------------------- | --------------------- | --------------------- |
| ML-KEM-768 keygen / encaps / decaps                                  | 0.23 / 0.25 / 0.25 ms | 10.1 / 10.3 / 12.4 ms |
| ML-KEM-1024 keygen / encaps / decaps                                 | 0.23 / 0.32 / 0.33 ms | 14.9 / 15.7 / 18.5 ms |
| X25519 DH                                                            | 0.72 ms               | 0.89 ms               |
| Ed25519 verify                                                       | 0.84 ms               | 1.62 ms               |
| `initiateSession` (today)                                            | 5.5 ms                | 8.8 ms                |
| Message round trip: 2 encrypts + 2 decrypts with DH ratchets (today) | 5.8 ms                | 13.1 ms               |

How to read the table:

- **ML-KEM is all array arithmetic**, so it loses about 40× without a JIT.
- **X25519 barely slows down without a JIT.** It runs on BigInt, which V8 implements natively. Hermes's BigInt has not been measured.
- **On a PC, ML-KEM costs nothing noticeable.**
- **Low-end phones are a guess.** A Cortex-A53-class phone might be 5-10× slower than the M4 interpreter, which puts ML-KEM-768 at roughly 50-120 ms per operation.
- **So the plan's rule:** ML-KEM runs at most once per side per chat, and never while someone is typing or reading.

### Invite-bound prekeys

**When the creator starts a chat:**

1. It generates a per-chat prekey: an X25519 key pair and an ML-KEM-768 seed. This is one keygen.
2. It runs that keygen while the "new chat" screen is opening, before the link is shown.
3. It publishes the prekey in the per-chat bundle, which the server already stores.
4. The link becomes `/c#<code>.<ttl>.<c>`, where:
   ```
   c = b64u(SHA-256("e2ee/s3/invite" ‖ id(creator) ‖ spkPk ‖ SHA-256(kemPk)))     43 characters
   ```

**When the joiner opens the link:**

1. It fetches the creator's bundle and refuses it unless it matches `c`.
2. It initiates immediately, with one encapsulation, and sends a hidden control message.
3. It does this during the network wait that joining already has.

**The creator's side:**

1. The creator decapsulates once, when the joiner's handshake arrives. It keeps the expanded key in memory for the life of the chat, so it never pays for a second keygen.
2. It replies at once with a control message. That stops the joiner attaching the 1.5 KB handshake to its later messages (§8.1, D3).
3. Both prekey halves are deleted when the chat ends.

**What one KEM operation per chat gives:**

- **Confidentiality against recorded traffic.** `SK` depends on the ML-KEM secret, and every root key in the chat descends from `SK` (stage 1).
- **The creator is authenticated against an active quantum attacker.**
  - Only the creator holds the seed behind `kemPk`, and the joiner knows `kemPk` from the link, which the server never sees.
  - SHA-256 holds up against a quantum attacker.
  - The Ed25519 signatures on the bundle stay, but security no longer rests on them.
- **Forward secrecy against a quantum attacker, bounded by the chat's lifetime.** The KEM seed is deleted when the chat ends, and that is at most a day. Signal's last-resort PQ prekeys live for days to weeks.
- **No one-time prekey pools.**
  - The prekey is per chat, and a 1:1 chat has exactly one joiner.
  - Re-initiations by the joiner, for recovery, reuse it. That is safe: ML-KEM is IND-CCA secure, and the per-SPK replay set (§8.6) catches replayed founding messages.
  - The OTP Redis pool, its publish endpoint, watermarks and replenishment can all be **deleted** from `brnr-api` and `brnr-contracts`.

**The rule this needs: only the joiner ever initiates.**

- A session the creator founded would authenticate the creator only through X25519, which a quantum attacker can break.
- So the joiner's client refuses `acceptSession` in a chat it joined.
- When the creator needs a new session (a recovery or refresh trigger), it sends a rekey request, and the joiner re-initiates.
- The existing tracker (§8.4) limits how often this can happen.
- The library adds an `initiatorOnly` flag to the state, or the app enforces the rule in `brnr-contracts`. The flag is safer, because the conflict flow (§8.3) otherwise accepts automatically.

**What it doesn't cover:**

- **The joiner is authenticated only by first use, as today.**
  - Whoever takes the seat first is "the peer".
  - The server knows the chat code, so it could take the seat itself. The real joiner would then find the chat full, which is visible, and safety numbers expose it.
  - Safety numbers v2 cover `kemPk` through a hash of the whole identity.
- **Post-compromise security within a chat against a quantum attacker.** A device whose state is stolen mid-chat stays readable, by an attacker with a future quantum computer, until the chat ends.
- **The link itself.** Whoever reads the link can join, as today.

### Cost per chat

|                   | Creator                           | Joiner                                | Server                                              |
| ----------------- | --------------------------------- | ------------------------------------- | --------------------------------------------------- |
| ML-KEM operations | 1 keygen (precomputed) + 1 decaps | 1 encaps                              | none: it checks lengths only, and never runs ML-KEM |
| Extra bytes       | uploads +1.6 KB (bundle)          | downloads +1.6 KB; sends +1.5 KB once | +1.6 KB per chat in Redis for 30 minutes            |
| Compared with 1.1 | no OTP generation or uploads      |                                       | OTP pools deleted, so less storage than today       |

- The founding message grows to about 13.7 KB. That is an estimate; the vector will give the exact number. Set the 2.0 wire cap to 16,384.
- The per-IP budget (4 MiB/day) and the 1 MB socket limit need no change.
- Ordinary messages after the handshake are byte-for-byte the same size as in 1.1, and cost the same to process.

### Keeping it instant on low-end devices

- **Precompute, never block.**
  - The creator's keygen runs while the "new chat" screen opens.
  - The joiner's encapsulation overlaps the bundle fetch.
  - The creator's decapsulation runs when the handshake arrives, before the message is shown, so it adds one wait of about 50-120 ms on a low-end phone (estimated) once per chat.
- **Web:** run brnr-e2ee in a Web Worker. Today's 5-13 ms per round trip on a slow PC is fine, but a worker keeps every frame free.
- **React Native:** Hermes has one JS thread, and every step above happens once per chat, so start without a worker.
- **Escape hatch for Hermes.**
  - If a low-end phone measures over about 150 ms per ML-KEM operation, swap the implementation behind `src/primitives.ts` for a native ML-KEM. `react-native-quick-crypto` ships one, built on OpenSSL 3.5, and it runs under 1 ms.
  - `primitives.ts` is already the only module that imports crypto, so the swap stays inside it.
  - Build this only if the measurement says so.
- **Code size.**
  - `ml_kem768` adds about 7 KB gzipped.
  - Load it lazily on web, because only chat setup needs it.
- **The bigger existing cost to watch is the DH ratchet, not ML-KEM.**
  - Every turn of the conversation costs 3 X25519 operations plus a keygen.
  - On V8 that is cheap, because BigInt is native. On Hermes it depends on the speed of Hermes's BigInt, which no one has measured.
  - Measure it in the same Hermes run as ML-KEM.

### Gates before release

1. **Measurements on two devices:**
   - a low-end Android phone (Cortex-A53 class, release Hermes build);
   - a low-end PC browser.
   - Targets: ML-KEM ≤ 150 ms per operation on the phone, and a message round trip ≤ 50 ms on both.
2. **A ProVerif or Tamarin model of the invite-bound handshake in CI.** Its main claim: a quantum adversary who can compute every X25519 and Ed25519 private key still cannot impersonate the creator to a joiner who has the link.
3. **Two ML-KEM implementations agree on the vectors** (noble and `node:crypto`), plus Wycheproof and ACVP vectors in CI.
4. **An outside audit before selling on security.**

## Stack options (history; superseded in part by "Final plan")

The question: would changing the stack (app, API, package) make 2.0 faster with no compromises? Short answer: JavaScript is slow in one place only, and every stack change trades something away.

**Where JavaScript is actually slow:**

- **Pure-JS lattice arithmetic (ML-KEM) on the Hermes interpreter.** It runs once per side per chat, at an estimated 50-120 ms on a low-end phone.
- **Possibly, BigInt-based X25519 on each DH ratchet turn on Hermes.** This is unmeasured.
- **Not slow:** PC browsers (ML-KEM is 0.25 ms) and the server, which never runs ML-KEM.

### Options

| Option                                                                                            | Fixes                                                                                                                                            | Costs and risks                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **A. Native primitives on mobile, TS everywhere else** (recommended)                              | Hermes speed, for ML-KEM and for X25519/Ed25519. Mobile gets OpenSSL 3.5's ML-KEM, which is more widely reviewed than any JS or Rust option here | A primitives provider in `createE2ee`; one native dependency (`react-native-quick-crypto` 1.x, a Nitro/JSI module using OpenSSL, sync API); needs the New Architecture, which a current Expo SDK makes mandatory anyway. Keys still pass through JS strings (THREATMODEL item 8 stays)                                                                                                                                                                    |
| **B. Rust core everywhere** (WASM on web, a napi-rs addon on the server, a JSI TurboModule on RN) | Speed everywhere; secrets can stay in Rust memory and be zeroized; one implementation                                                            | A full rewrite of the protocol (about 3,900 lines, plus the state machine), a multi-platform release pipeline, and `'wasm-unsafe-eval'` added to the web CSP. The RN binding (`uniffi-bindgen-react-native` 0.31) says it "should not yet be used in production". There is no third-party audit of libcrux-ml-kem (0.0.12, pre-0.1, zeroize only from 0.0.13, NEON path unverified), and dalek's last audit was 2019. Hermes can't run WASM in production |
| **C. Native Kotlin/Swift app**                                                                    | Nothing that A doesn't fix                                                                                                                       | Rewriting the UI. The slowness is in crypto, not the UI                                                                                                                                                                                                                                                                                                                                                                                                   |
| **D. Faster server stack (Go, Rust or Bun)**                                                      | Nothing measured                                                                                                                                 | The server's per-message work is a JSON parse, a canonical check and Redis. Its cost is connections and Redis, not CPU in crypto                                                                                                                                                                                                                                                                                                                          |

**A is the pick for a consumer product.** It fixes the one measured problem with one dependency and no rewrite. It also adds a second, independent ML-KEM implementation in production: web uses noble and mobile uses OpenSSL, and the vectors keep them in agreement. B is better in the long run, but it is an engineering project, and its binding and audit status are weaker today than A's. Revisit B when one of these happens:

- a security buyer or auditor requires key zeroization or side-channel claims that JS cannot make;
- a second native platform (iOS or desktop) makes one shared core pay for itself;
- A misses the performance targets.

### Option A in detail

1. **Upgrade the app first.**
   - Move from Expo SDK 54 (RN 0.81, legacy architecture) to SDK 58 (RN 0.88). SDK 54 is the last SDK with the legacy architecture, so the move is forced anyway.
   - The move brings the New Architecture and Hermes V1, the default since RN 0.84.
   - Re-measure on the new runtime before anything else, because Hermes V1 may change the numbers.
   - AOT-compiled Hermes ("Static Hermes") hasn't shipped, so don't plan on it.
2. **A primitives provider in brnr-e2ee.**
   - `createE2ee({ primitives })`. The default is noble, for web and Node.
   - A second provider is written against the **Node `crypto` API**. It runs on Node through `node:crypto` (Node ≥ 24.7) and on RN through `react-native-quick-crypto`, which mirrors that API.
   - CI runs the whole vector and test suite under both providers on Node. This replaces the reference-only `node:crypto` check proposed earlier.
   - `src/primitives.ts` stays the only module that touches crypto.
3. **Use ChaCha20-Poly1305 (IETF), with key and nonce derived from `mk'`.**
   - It replaces XChaCha20-Poly1305 with a random nonce.
   - Each message key is used exactly once, so a derived nonce is safe.
   - Every message loses 24 bytes and one RNG draw.
   - The AEAD becomes one that OpenSSL, `node:crypto` and quick-crypto all have natively, whereas XChaCha needs libsodium on mobile.
   - With no compatibility to keep, this is the only cheap moment to make the change.
4. **Gate:** confirm that quick-crypto imports an ML-KEM private key from its 64-byte seed (seed-only PKCS#8, as OpenSSL 3.5 supports) and takes deterministic encapsulation randomness for vectors. **Unverified.** If it can't, store the seed and re-derive it through a small native call, or keep noble for keygen only.
5. **Web:** keep noble. Optionally move brnr-e2ee into a Web Worker to keep frames free.
6. **Server:** no stack change. Delete the OTP pool path (see "Invite-bound prekeys").

Sources: crates.io and npm registries, libcrux `verification_status.md` and CHANGELOG, uniffi-bindgen-react-native docs, Expo SDK 55 changelog, the RN 0.84 and 0.88 blogs, and the react-native-quick-crypto coverage table (all read 2026-12-03 by a research agent). Nothing in this section was built or run on a device.

## Owner decisions (2026-12-03)

1. **Runtime:** BRNR mobile is React Native with Hermes, to be distributed as Android APKs. It is not actively maintained yet.
2. **Goal:** make BRNR ready for a world with quantum computers, and sell on that.
3. **Servers:** the caps and storage can grow.
4. **Compatibility:** drop every past version. There are no active users.

## BRNR app impact

Found in `../brnr`, the monorepo for brnr-api, brnr-contracts, brnr-mobile and brnr-web. Everything below must change with 2.0:

- **Version pins.** `brnr-e2ee` is pinned to `1.1.0` in all four packages.
- **Envelope cap.**
  - `MAX_E2EE_BODY_BYTES = 12288` (`brnr-contracts/src/limits.ts:7`). It is enforced by the API DTO and by `isAcceptableE2eeBody`.
  - A gateway test asserts it equals `LIMITS.MAX_WIRE_BYTES`, so it moves with the library's new cap.
  - Socket.IO and HTTP limits are 1 MB, so they are fine.
  - The 4 MiB/day per-IP storage budget allows fewer founding messages.
- **One-time prekey checks.** The 32-byte X25519 one-time prekey checks will reject ML-KEM keys. They are in `brnr-api/src/chat/dto.ts:250-252` (a 43-character regex) and `brnr-api/src/chat/e2ee.ts:63-69`.
  - With invite-bound prekeys, the whole OTP path goes away instead: the pool, its DTO, publish limits, watermarks and `refreshPrekeys` batches.
- **Suite string.** It is hard-coded in `brnrAd` (`brnr-contracts/src/e2ee/session.ts:106-115`). `E2EE_PROTOCOL = 2`, and the `DeviceBundleV2` and `MessageV2` types, change too.
- **SecureStore cap.** `MAX_SECRET_BYTES = 2048` (`brnr-mobile/src/crypto/e2ee/store.ts:57`). The seed format keeps PQ secrets at 64 bytes, so the cap holds.
- **Hermes performance.** Unmeasured; accepted risk (SPEC-2.0 §18).
- **Docs.** Two are already stale before any of this:
  - `docs/privacy-policy.md:28-30` names XSalsa20-Poly1305 (the tweetnacl era).
  - `SECURITY.md:100-104` names only the v1 suite.
  - `docs/export-compliance.md` must add ML-KEM.
- **Not affected.** Multi-device: BRNR has no device lists or link ceremony. Push: payloads carry only a wake token.

## What BRNR can claim

The owner's goal includes being ready for a "post-Riemann-proof" world. A proof of the Riemann Hypothesis would not weaken any algorithm here:

- **Elliptic-curve and lattice security.** It doesn't rest on the Riemann Hypothesis.
- **Factoring.** A proof gives no fast factoring algorithm.
- **Results that assume the Riemann Hypothesis.** Some already do, for example deterministic primality tests. They are believed true and are used as if proven.

Security buyers will spot this claim, and it would undercut the credible ones. Leave it out of all copy.

**AI-assisted cryptanalysis** is a fairer worry, and the design already answers it in two ways:

- the hybrid design means an attacker must break both X25519 and ML-KEM;
- dropping old suites keeps the design small enough to review.

**Claims that 2.0 supports:**

- "Post-quantum encryption: every chat is protected by X25519 and ML-KEM (NIST FIPS 203) together, so recorded messages stay private even against a future quantum computer."
- "Your invite link proves who made the chat, even to an attacker with a quantum computer."

**Claims 2.0 does not support:**

- "Quantum-proof"
- "Quantum-safe authentication"
- "Unbreakable"
- Anything implying an audit. `docs/voice.md:28` already bans "unhackable".

The unaudited status matters more for a product that sells on security than for one that doesn't. An independent audit of 2.0 is the strongest claim BRNR could add.

## Not verified

- No full text of any ePrint paper was read.
- Chrome 155 WebCrypto ML-KEM is listed but still marked "Proposed".
- FIPS 206 status and HQC FIPS draft status are from secondary sources.
- The CNSA 2.0 dates are from secondary sources.
- There is no Hermes benchmark. `--jitless` V8 is a stand-in, and the low-end phone figures are extrapolated from it.
- The v3 wire size is an estimate, not a vector. With ML-KEM-1024 the largest founding message is about 14.3 KB (13.7 KB with 768), under a 16,384 cap.
- The BRNR app facts come from a read-only survey of `../brnr`, not from running it.
- The QuantaKrypto credit in noble 0.7.1 may or may not be a formal audit.
