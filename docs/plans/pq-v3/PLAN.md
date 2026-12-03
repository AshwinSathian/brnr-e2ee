# brnr-e2ee 2.0: hybrid post-quantum protocol v3

Status: building · Tier: full · Baseline: b9f2d30 · Updated: 2026-12-03
Now: S3 doing (built, reviewed; mutation pending). S4 and S5 built ahead; each closes after the full mutation run on the current head.

## Outcome

brnr-e2ee 2.0.0 implements SPEC-2.0 (suite `x25519-mlkem1024-chacha20poly1305-sha256-v3`) and nothing else: v1, v2, Ed25519, device lists, link, recovery and multi-session code, tests, vectors and docs are gone, and an independent reference implementation reproduces every v3 vector.
Done when:

- `npm run verify && npm run docs && npm run lint:package` exits 0 at the end of every slice (C-VERIFY<n>)
- `npm run mutation` exits 0 (≥ 90% overall, ≥ 85% per file), run by hand per slice and logged (600 s check cap)
- `grep -rniE 'ed25519\.(sign|verify|getPublicKey|utils)|ed25519PublicKey|devicelist|recoverytracker|xchacha|"v": ?[12][,}]' src test vectors README.md` finds nothing (C9)
- `E2EE_ERROR_CODES` equals the 16 codes of SPEC-2.0 §14 (`test/errors.codes.test.ts`), each with a driver in `test/errors.exhaustive.test.ts` (C8)

## Decisions

- [one-way] Add runtime dependency `@noble/post-quantum`, exactly `0.7.1` (npm, by paulmillr, same author as the three noble deps; its deps are the exact noble versions already pinned). Reason: SPEC-2.0 §3. Decided: owner 2026-12-03 (reimplementation prompt)
- [one-way] ML-KEM-1024 instead of ML-KEM-768: new suite id, `kemEk`/`kemCt` 1,568 bytes, conformance data for 1024 only. Reason: margin after Anthropic's 2026-11-30 structured-lattice papers, before any release (SPEC-2.0 §3.1). Decided: owner 2026-12-03
- [one-way] Break every public API, wire, state and vector contract; no 1.x input is accepted or migrated. Reason: no users; SPEC-2.0 §0. Decided: owner 2026-12-03
- [one-way] Delete v1/v2 code, tests and vectors instead of deprecating them. Reason: prompt "delete, don't deprecate". Decided: owner 2026-12-03
- Build v3 beside 1.x in `src/v3/` and `test/v3/`, then cut over in S8 (move into `src/`, delete 1.x). Reason: v3 structs change every layer at once, so an in-place rewrite breaks `verify` from the first schema change until the last; side-by-side keeps every gate green each slice. Rejected: in-place mutation of v2, which needs a coherent intermediate protocol, vectors and ref at every slice.
- Shared modules are extended in place, not forked: `primitives.ts` (ML-KEM, ChaCha20-Poly1305 IETF, input copies, `ops.kem*`), `context.ts`, `errors.ts` (adds `E2EE_SESSION_EXISTS` in S4), `jcs.ts`, `drbg.ts`, padding in `codec.ts`. Reason: reuse; v3 needs them unchanged or extended.
- v3 vectors go to `vectors/v3/` with their own generator and ref check (`vectors:check:v3`, `ref:check:v3` in `verify`) until S8 moves them to `vectors/`. Reason: spec file names (`ratchet-linear.json`, `padding.json`, `jcs.json`) collide with 1.x files during the parallel phase.
- Spec §19 open item answered: Node 24.19 `node:crypto` imports a seed-only PKCS#8 ML-KEM-1024 key (checked 2026-12-03, recorded in SPEC-2.0 §19). Reason: the ref can then do keygen from `kemSeed` independently of noble. S1 adds a differential test noble vs `node:crypto` to confirm equal `kemEk`.
- Mutation covers old and new files every slice: S1 sets `mutate: ["src/**/*.ts", "!src/index.ts"]`, and each slice from S2 logs the per-file gate lines for `src/v3/*`. Reason: the gate must see v3 as it lands, not first at S8; old files are unchanged so they cost time, not risk.
- `E2EE_SESSION_EXISTS` and `E2EE_PREKEY_UNKNOWN` join the shared `errors.ts` in the slice that first raises them (S4 and S3; moved from S2, see Log 2026-12-04); the 1.x exhaustive test gets a logged exemption for it until S8. The v3 exhaustive test asserts against a literal list of the 16 §14 codes. Reason: no 1.x path can raise it, and the shared list keeps the five deleted codes until S8.
- The noble-vs-`node:crypto` differential test skips when `node:crypto` lacks ML-KEM (Node 22 in the CI matrix ships OpenSSL 3.0). Reason: `verify` runs it on `.nvmrc` 24.19; the ref check covers it again in S7.
- [one-way] SPEC-2.0 §5.3 amendments: `createInvite` also checks `kemEk == KeyGen(prekey.kemSeed).ek` and validates conversationId, bundle, prekey in that order; `verifyBundle` turns every `E2eeError` into false and lets non-`E2eeError` (library bugs) propagate. Reason: a bundle with a swapped ML-KEM key must not get an invite; a masked library bug would read as a bad bundle. Decided: owner 2026-12-04
- ML-KEM-1024 stays despite the 75-180 ms Hermes estimate exceeding the 150 ms rule. Reason: owner accepts the cost; Hermes is unmeasured. Decided: owner 2026-12-04
- C8 runs the dedicated `test/errors.codes.test.ts`. Reason: the old command matched no tests and passed vacuously. Decided: owner 2026-12-04
- [one-way] SPEC-2.0 §6.3: `initiateSession` validates `commitment` and `psk` as plain parameters before parsing the bundle (SPEC 1.x §4.8), so a malformed commitment is `E2EE_INVALID_INPUT` and `E2EE_IDENTITY_MISMATCH` means a well-formed commitment that does not match. Reason: §4.8 already orders plain parameters first; the reference implementation must agree on the code. Rejected: running malformed commitments through verifyBundle (IDENTITY_MISMATCH), which breaks §4.8. Decided: agent 2026-12-04 (S3 review), owner to confirm

## Out of scope

- The BRNR web app and server changes in `../brnr` (next session).
- The optional ProVerif model (slice 10 of the prompt): `proverif` isn't installed, and the prompt marks it optional.
- Publishing to npm; the version is set to 2.0.0 only.

## Questions

- None.

## Assumptions

- One feature branch `feat/2.0-pq`, one commit per slice, no PR opened unless asked.
- The wall-clock bench baseline (`test/data/bench-baseline.json`) is re-recorded locally in S8, since v3 costs differ.
- Spec interpretations or fixes are logged with a reason and applied to SPEC-2.0.md in the same slice.

## Slices

### S1: Primitives: ML-KEM-1024, ChaCha20-Poly1305, copies [done]

Goal: `primitives.ts` gains `kemKeygen(seed)`, `kemEncaps(ek, m)` (FIPS 203 §7.2 ek check → `E2EE_INVALID_KEY`), `kemDecaps(dk, ct)`, `chachaSeal/Open` (12-byte nonce), copies every input, counts `ops.kemKeygen/kemEncaps/kemDecaps`. ACVP keyGen + encapDecap (1024), Wycheproof `mlkem_1024_*`, C2SP CCTV `modulus` and `strcmp` (1024) vendored under `test/data/` with source and licence; noble-vs-`node:crypto` keygen differential.
Touch: `package.json`, `package-lock.json`, `scripts/check-deps.mjs`, `test/defects.test.ts`, `SPEC-2.0.md`, `docs/research/post-quantum.md`, `docs/research/reimplementation-prompt.md`, `src/primitives.ts`, `test/v3/primitives.test.ts (new)`, `test/v3/primitives-copies.test.ts (new)`, `test/v3/mlkem-conformance.test.ts (new)`, `test/data/mlkem (new)`, `test/data/wycheproof`, `stryker.config.mjs`
Checks: C1, C1b, C-VERIFY1

- Risk: vendored conformance files are large (ACVP JSON is MBs). Detect: repo size diff. Fallback: keep only the ML-KEM-1024 cases, recorded in `test/data/mlkem/NOTICE.md`.
- Risk: noble's ek check is not exposed. Detect: unreduced-coefficient test passes without `E2EE_INVALID_KEY`. Fallback: implement the §7.2 modulus check (decode 12-bit, all < 3329) in `primitives.ts`.

### S2: Identity, prekey, bundle, invite [done]

Goal: v3 constants, schemas and codec for `DeviceIdentity`, `Prekey`, `Bundle`; `generateIdentity`, `generatePrekey` (draws `seed`,`kem-seed`,`psk`; equality checks → `E2EE_RNG_UNAVAILABLE`), `buildBundle`, `parseBundle`, `createInvite`, `verifyBundle` (constant-time, never throws). Ports 1.x keys/codec/parsers tests that still apply; logs which are deleted.
Touch: `src/parse.ts (new)`, `src/schemas.ts`, `src/context.ts`, `src/x3dh.ts`, `src/types.ts`, `src/drbg.ts`, `src/v3/constants.ts (new)`, `src/v3/schemas.ts (new)`, `src/v3/types.ts (new)`, `src/v3/keys.ts (new)`, `src/v3/invite.ts (new)`, `src/v3/e2ee.ts (new)`, `SPEC-2.0.md`, `test/v3/keys.test.ts (new)`, `test/v3/invite.test.ts (new)`, `test/v3/parsers.test.ts (new)`, `test/v3/helpers.ts (new)`
Checks: C2, C-VERIFY2

- Risk: stored prekey JSON exceeds the 400-byte target. Detect: C2 asserts `JSON.stringify(prekey).length < 400`. Fallback: report as a spec issue.

### S3: Handshake (hybrid PQXDH) [doing]

Goal: `initiateSession` and `acceptSession` per §6, with check order exactly as §6.3/§6.4; `pskTag` verified before any KEM op (counted test: zero `ops.kem*` on bad tag); both sides derive equal `SK`; draw order `ek`,`encaps`,`dhs`. Candidate states refuse `serializeState`.
Touch: `src/v3/x3dh.ts (new)`, `src/v3/schemas.ts`, `src/v3/types.ts`, `src/v3/e2ee.ts`, `src/v3/state.ts (new)`, `src/v3/ratchet.ts (new)`, `src/errors.ts`, `test/errors.exhaustive.test.ts`, `test/v3/handshake.test.ts (new)`, `test/v3/uks.test.ts (new)`, `test/v3/state.test.ts (new)`, `test/v3/helpers.ts`
Checks: C3, C-VERIFY3

- Risk: a forged `kemCt` surfaces as anything but `E2EE_DECRYPT_FAILED`. Detect: C3 "6. a wrong kemCt under a valid tag" (accept succeeds silently; S4 asserts the first decrypt fails). Fallback: none; fix the code.

### S4: Ratchet, AEAD, single-session state [todo]

Goal: `encrypt`/`decrypt` per §7, state schema and invariants §9, `inspectSession`, re-stamp/prune §9.3, founding resend, `E2EE_SESSION_EXISTS`, handshake-to-initiator → `E2EE_INVALID_INPUT`, `MAX_WIRE_BYTES` 16,384, counted-operation budget §15 with `ops.kem*`. Ports 1.x ratchet, bounds, sessions, edges, defects, fuzz, model tests that apply.
Touch: `src/v3/ratchet.ts`, `src/v3/session.ts (new)`, `src/v3/state.ts`, `src/v3/schemas.ts`, `src/v3/types.ts`, `src/v3/e2ee.ts`, `src/v3/constants.ts`, `src/errors.ts`, `test/errors.exhaustive.test.ts`, `test/v3/ratchet.test.ts (new)`, `test/v3/session.test.ts (new)`, `test/v3/state.test.ts`, `test/v3/bench.test.ts (new)`, `test/v3/data/bench-baseline.json (new)`, `test/v3/fuzz.test.ts (new)`, `test/v3/model.test.ts (new)`, `test/v3/constants.test.ts (new)`, `test/v3/helpers.ts`
Checks: C4, C4b, C-VERIFY4

- Risk: state invariant gaps let a candidate persist the prekey sk. Detect: C4 asserts `serializeState(candidate)` throws `E2EE_INVALID_STATE`. Fallback: none.

### S5: KeyStore and withSession [todo]

Goal: §10 `withSession` with `pendingPrekeyDelete` crash recovery (crash between `putSession` and `deletePrekey` is flushed next call); prekey deleted only after the session is durable. A two-party in-memory conversation through `withSession` is the e2e.
Touch: `src/v3/withSession.ts (new)`, `src/v3/types.ts`, `SPEC-2.0.md`, `test/v3/store.ts (new)`, `test/v3/withSession.test.ts (new)`, `test/v3/conversation.e2e.test.ts (new)`
Checks: C5, C5e, C-VERIFY5

### S6: Safety numbers v2 and report disclosure v3 [todo]

Goal: `safetyNumber(state)`, `verifySafetyNumberPayload` with version 2 and `idDigest` §11; report disclosure §12 with 12-byte nonce. Exhaustive v3 error test covers every §14 row.
Touch: `src/v3/fingerprint.ts (new)`, `src/v3/report.ts (new)`, `src/v3/e2ee.ts (new)`, `src/v3/types.ts (new)`, `test/v3/fingerprint.test.ts (new)`, `test/v3/report.test.ts (new)`, `test/v3/errors.exhaustive.test.ts (new)`
Checks: C6, C8v3, C-VERIFY6

### S7: v3 vectors and reference implementation [todo]

Goal: §19 vectors (positive and the six negatives) under `vectors/v3/`, generated after S1–S6 pass; `scripts/ref/` v3 reproduces each from the spec, ML-KEM via `node:crypto` (keygen from seed, decaps of the vector `kemCt`). `MAX_WIRE_BYTES` worst case recorded in SPEC-2.0 §15.
Touch: `scripts/vectors-v3.ts (new)`, `scripts/gen-vectors-v3.ts (new)`, `scripts/ref/ref-v3.mjs (new)`, `scripts/ref/check-v3.mjs (new)`, `vectors/v3 (new)`, `package.json`, `SPEC-2.0.md`, `test/v3/vectors.test.ts (new)`
Checks: C7, C7b, C-VERIFY7

- Risk: ref and lib share a bug because one author wrote both. Detect: ref is written from the spec text only, never importing `src/`. Fallback: none.

### S8: Cutover: delete 1.x, move v3 into place [todo]

Goal: `git mv src/v3/* src/`, `test/v3/* test/`, `vectors/v3/* vectors/`; delete every 1.x module, test, vector and script; drop Ed25519/xchacha primitives and dead error codes; exports and `test/api.types.test.ts` list only v3; README quick start rewritten (runs in `test/readme.test.ts`); `check-deps`, stryker, `verify` script paths updated; bench baseline re-recorded.
Touch: `src`, `test`, `test/errors.codes.test.ts (new)`, `vectors`, `scripts`, `package.json`, `stryker.config.mjs`, `eslint.config.js`, `README.md`, `test/data/bench-baseline.json`
Checks: C9, C8, C-VERIFY8

### S9: Docs and version [todo]

Goal: SPEC-2.0 merged into `SPEC.md`, `SPEC-2.0.md` deleted; `THREATMODEL.md` rewritten from §18; `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md` and `docs-site` (regenerated by `npm run docs`) describe only v3; `package.json` version `2.0.0`, keywords updated.
Touch: `SPEC.md`, `SPEC-2.0.md`, `THREATMODEL.md`, `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `README.md`, `docs-site`, `package.json`, `docs/research/reimplementation-prompt.md`
Checks: C10, C-VERIFY9

## Log

- 2026-12-03: Plan started at b9f2d30.
- 2026-12-03: Plan review (jig-reviewer): fixed mutate glob for src/v3, SESSION_EXISTS vs 1.x exhaustive test, C9 matching the X25519 import path, Node 22 CI matrix vs node:crypto ML-KEM, per-slice verify checks, C8 able to fail, docs + lint:package gates, C7b §19 completeness.
- 2026-12-03: Mutation is not in checks.json (runs longer than the 600 s check cap); each slice logs its `npm run mutation` gate line instead.
- 2026-12-03: Approved by agent; one-way doors (new dep, API break, deletion) were decided by the owner in the reimplementation prompt, so no gate applied.
- 2026-12-03: Owner moved the suite to ML-KEM-1024 after Anthropic's 2026-11-30 lattice papers (judged impractical against ML-KEM by the authors, CIRG and Trail of Bits; taken as margin). S1 switched to `ml_kem1024`, 1024 conformance data re-vendored (768 removed), a 768/512 substitution test added, `node:crypto` 1024 seed import confirmed; SPEC-2.0 gains §3.1 and updated §15/§18/§19, research doc gains a dated amendment with re-measured timings. CCTV `unluckysample` dropped (FIPS 203 ipd keygen). The stale 768 mutation run was stopped.
- 2026-12-03 23:14: jig verify S1: C1 pass; C1b pass; C-VERIFY1 pass
- 2026-12-04: S1 mutation gate: `mutation-gate: overall 97.38% (2491/2558)`, src/primitives.ts 98.86% (87/88), every file ≥ 85%. S1 done: primitives gain ML-KEM-1024 (keygen from seed, encaps with supplied m, never-failing decaps, own FIPS 203 §7.2 ek check), ChaCha20-Poly1305 IETF, input copies and `ops.kem*`; conformance (ACVP, Wycheproof, CCTV, node:crypto differential) in `test/v3/mlkem-conformance.test.ts`. 1.x tests: none ported or deleted in this slice; `test/defects.test.ts` D14 dependency list updated for `@noble/post-quantum`. Pre-existing flake seen once: `test/security/bounds.test.ts` F2 wall-clock compare under parallel load (passes alone; skipped in CI; deleted in S8).
- 2026-12-04: S1 review round 1 (fix first, 5 findings). scope-change (ML-KEM-1024): intentional, the owner asked for it in this session. Fixed: C10 greps the 1024 suite id; new `test/v3/primitives-copies.test.ts` spies on noble and fails if any `cp()` is removed (checked: 2 failed with cp as identity); `kemDecaps` maps a wrong-length ciphertext to E2EE_INVALID_INPUT and a bad dk to E2EE_INVALID_STATE instead of leaking noble errors; conformance tests assert exact outcomes instead of any throw.
- 2026-12-04 00:37: jig verify: C1 pass; C1b pass; C2 FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C3 FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C4 FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C4b FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C5 FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C5e FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C6 FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C8v3 FAIL (exit 1 (expected 0): exclude: **/node_modules/**, **/.git/**); C7 FAIL (exit 1 (expected 0): npm error A complete log of this run can be found in: /Users/ashwinsathian/.npm/_logs/2026-12-03T18_42_08_500Z-debug-0.log); C8 pass; C9 FAIL (exit 1 (expected 0): README.md:352:- any change to a label, KDF input, primitive or limit that affects the wire is a new **suite id**; 1.0 implements `x25519-xchacha20poly1305-sha256-v1`, and 1.1 adds `x25519-xchacha20pol); C10 FAIL (exit 1 (expected 0): ); C7b FAIL (exit 1 (expected 0): ); C-VERIFY1 pass; C-VERIFY2 pass; C-VERIFY3 pass; C-VERIFY4 pass; C-VERIFY5 pass; C-VERIFY6 pass; C-VERIFY7 pass; C-VERIFY8 pass; C-VERIFY9 pass. checks changed since the last record: C1 (cmd), C10 (cmd)
- 2026-12-04: The previous evidence line ran every slice's checks (`jig verify` without `--slice` once no slice was `doing`); C2-C10 fail there only because their slices are unbuilt. It also showed C8 passing vacuously (`-t` matched no test), so C8 now names a dedicated `test/errors.codes.test.ts` that S8 writes. Evidence from here uses `--slice`.
- 2026-12-04 00:41: jig verify S1: C1 pass; C1b pass; C-VERIFY1 pass. checks changed since the last record: C8 (cmd)
- 2026-12-04 00:45: jig verify S1: C1 pass; C1b pass
- 2026-12-04: S2 started. Touch changed: the generic strict-parse rules move from the 1.x `src/schemas.ts` to a shared `src/parse.ts` (rule 3 takes the known suite list as a parameter), so v3 parses with its own suite; `drbgRng` takes the personalisation (v3 uses "e2ee/v3/test"); `RngPurpose` gains `kem-seed`, `psk`, `encaps`. `E2EE_SESSION_EXISTS` moves to S4, where it is first raised (nothing in S2 can raise it). `createInvite` also checks `kemEk` against the prekey (SPEC-2.0 §5.3 updated).
- 2026-12-04 00:49: jig verify S2: C2 pass; C-VERIFY2 pass
- 2026-12-04: S2 review (2 rounds, ready, 6 Nits). 1.x tests ported to v3: keys/bundle property tests (test/security/parsers.test.ts bundle cases to test/v3/parsers.test.ts; key-generation cases to test/v3/keys.test.ts). Deleted with no v3 counterpart, removed at S8: Ed25519 identity signing, signed-prekey and one-time-prekey rotation, bundle-signature checks (v3 authenticates bundles with the invite commitment). 1.x codec tests stay unchanged; v3 adds no codec code. SPEC-2.0 §5.3 now says `verifyBundle` turns every `E2eeError` into false and lets non-`E2eeError` (library bugs) propagate. "53 tests" counts all six test/v3 files.
- 2026-12-04: S3 started while the S2 mutation run finishes (S2 closes once its gate line is logged). Touch changed: `src/v3/ratchet.ts` holds `kdfRk` (the initiator's §7.2 init needs it; S4 adds the rest there). `src/errors.ts` gains `E2EE_PREKEY_UNKNOWN` now, because acceptSession raises it; the 1.x exhaustive test exempts it (V3_ONLY) until S8, as the Decision already does for `E2EE_SESSION_EXISTS`. `test/v3/state.test.ts` covers the §9.2 invariants that parseState and serializeState need for the candidate refusal; C3 runs it.
- 2026-12-04 01:07: jig verify S3: C3 pass; C-VERIFY3 FAIL (exit 1 (expected 0): [warn] Code style issues found in the above file. Run Prettier with --write to fix.). checks changed since the last record: C3 (cmd)
- 2026-12-04 01:12: jig verify S3: C3 pass; C-VERIFY3 pass
- 2026-12-04: Owner approved the §5.3 amendments, the ML-KEM-1024 Hermes cost and the C8 rewrite (recorded as Decisions).
- 2026-12-04 01:21: jig verify S3: C3 pass; C-VERIFY3 pass
- 2026-12-04: S3 review: round 1 fix first (2 Important: KEM implicit rejection untested under a valid tag; psk checked after the bundle), fixed in c6e98c0; round 2 ready, 3 Nits. The owner Decisions of 2026-12-04 come from the owner's chat reply "Approve and keep going".
- 2026-12-04: S4 built ahead of S2's close (mutation still running). `E2EE_SESSION_EXISTS` joins errors.ts, exempt in the 1.x exhaustive test (V3_ONLY) as decided. 1.x tests ported to test/v3: padding and strict unpad, previous-chain decrypt (D1), skip limits, replay and prevRemoteDh cap, forged {dh: SPK_B} (F-2), AAD binding (D9), plaintext and padding through the API (D10), encrypt edges, F2 string-length rule, AD-sender edge, responder-missing-ckr edge, fuzz (parse, decrypt, accept), the conversation model (now one session, with replays, reloads and clock jumps), and the §15 bench. No v3 counterpart, deleted at S8: identity pins (D2, F-3), SPK retention (D4), OTPs (D5), sid routing, multi-session eviction and retirement, session conflict and recovery (R1-R5, sessions.test.ts), mixed v1/v2 suites (suites.test.ts), device lists, link and sealed account keys. The §15 counts match the spec exactly (accept: 2 HKDF, 4 X25519, 1 keygen, 1 decaps; decrypt: 2,001 KDF_CK, 3 HKDF, 3 X25519, 1 AEAD).
- 2026-12-04 01:35: jig verify S4: C4 pass; C4b pass; C-VERIFY4 pass
- 2026-12-04: S5 built. SPEC-2.0 §10 now says how the peer check works without a `peerDeviceId` parameter (against the loaded state's peer) and that a candidate `out.state` writes nothing. 1.x withSession tests ported where they apply: argument checks before the lock, plain-object result, foreign-conversation state, fn and store errors propagate, version mismatch, lock against ratchet forks (D13), crash points around putSession and the prekey deletion. Deleted with no v3 counterpart: OTP and replay-record flushing, tracker persistence and recovery flows.
- 2026-12-04 01:43: jig verify S5: C5 pass; C5e pass; C-VERIFY5 pass
- 2026-12-04: S2 mutation (full run on de919a2, 65 min): overall 97.12% (2560/2636), every file ok except src/v3/constants.ts 36.36% (4/11): no S2 test pinned LEN and LIMITS. Fixed by test/v3/constants.test.ts (values from SPEC-2.0 §4.1, §15); targeted run src/v3/constants.ts 100.00% (11/11). S2 done.
- 2026-12-04: S4 review round 1: fix first, 2 Important (the cap test passed with the wrong keys dropped; the wall-clock gate had no baseline and skipped silently), 2 Nits (re-stamp only tested on createdAt; the model accepted any failure). Fixed: the cap test asserts which groups survive, plus an equal-stamp (dh, n) tie-break case; the re-stamp test covers pending and skipped stamps at and past the tolerance; the model allows a failed delivery only for a replay or after more than the TTL of forward clock time; a missing baseline now fails, and test/v3/data/bench-baseline.json is recorded (Node 24.19, M4 Pro, idle).
- 2026-12-04 01:55: jig verify S4: C4 pass; C4b pass; C-VERIFY4 pass
