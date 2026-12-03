# Prompt: implement brnr-e2ee 2.0

> 2026-12-04: `SPEC-2.0.md` has since been merged into [`SPEC.md`](../../SPEC.md) and deleted. Its section numbers are unchanged, so the citations below still point at the right sections of SPEC.md.

Paste everything below the line into a new Claude Code session opened in this repository.

---

Implement brnr-e2ee 2.0.0 in this repository, as specified in `SPEC-2.0.md`. This is a breaking rewrite of the protocol. There are no users and no backward compatibility: no 1.x message, key, state or vector survives.

**Read first, in this order:**

1. `SPEC-2.0.md`. It is normative, and where it disagrees with any other file, it wins.
2. `docs/research/post-quantum.md`: "Final plan" and "Adversarial review" give the reasons behind the spec.
3. `SPEC.md` (1.x). SPEC-2.0 carries over many of its sections by reference: the encodings §4, the padding §7.5, the ratchet steps §7.6, safety-number chains §12, reports §14, the RNG rules §15, and the error discipline §16.
4. `THREATMODEL.md`, then the source in `src/`, `test/`, `scripts/` and `vectors/`.

**Decisions already made. Don't revisit them; raise a concern only if the spec is wrong:**

- one suite, `x25519-mlkem1024-chacha20poly1305-sha256-v3` (ML-KEM-768 until 2026-12-03, SPEC-2.0 §3.1);
- ML-KEM-1024 through `@noble/post-quantum`, pinned to exactly `0.7.1`, imported only in `src/primitives.ts`;
- ML-KEM private keys stored as the 64-byte seed;
- no Ed25519, no device lists, no link ceremony, no account keys, no one-time prekeys, no recovery tracker, and only one session per conversation;
- invites carry a commitment `c` and a `psk`, and only the initiator (the joiner) founds a session;
- ChaCha20-Poly1305 with a random 12-byte nonce (never a derived one);
- noble everywhere: no native provider, no Rust, no WASM;
- the owner accepted shipping without a device measurement or an external audit (SPEC-2.0 §18).

**How to work:**

- **Plan first.** This repo uses jig. Start with the `jig:plan` skill and write a plan with vertical slices and executable acceptance checks. Then build slice by slice with `jig:build`, on a branch off `main`. Never commit to `main`.
- **Tests before code in every slice.** The 1.x suite is the model for quality, not the code to keep. Each 1.x test is either ported to v3 or deleted because its feature is gone. Record which in the slice log.
- **Delete, don't deprecate.** Remove v1 and v2, Ed25519 and every removed feature from `src/`, `test/`, `vectors/`, the exports, the README and the docs-site. Run the type checker and `npm run check:deps` as the deletion guard.
- **Keep every repo gate green at the end of each slice:** `npm run verify`, the mutation gate (`npm run mutation`), the exhaustive error test (one test per row of SPEC-2.0 §14), the counted-operation benchmark (SPEC-2.0 §15, which now counts ML-KEM operations), and `test/readme.test.ts`.
- **Generate vectors only after the code passes its tests.** Then make `scripts/ref/` reproduce them independently, using `node:crypto` for ML-KEM. SPEC-2.0 §19 says what to do if `node:crypto` can't import a seed. Record the outcome in that section.

**Suggested slices** (adjust in the plan if you find a better cut):

1. **Primitives.**
   - An ML-KEM-1024 wrapper: keygen from seed, encapsulation with supplied `m`, decapsulation, and the encapsulation-key check mapped to `E2EE_INVALID_KEY`.
   - ChaCha20-Poly1305 IETF.
   - Copies of all inputs.
   - Conformance in CI: ACVP `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`, the Wycheproof `mlkem_1024_*` files and the C2SP CCTV ML-KEM-1024 files, vendored with their source and licence noted.
   - Add `kemKeygen`, `kemEncaps` and `kemDecaps` to `ops`.
2. **Encodings and schemas.** v3 structs, lengths, the strict parse order and the error codes.
3. **Identity, prekey, bundle and invite.** `createInvite` and `verifyBundle`, with a constant-time commitment compare.
4. **Handshake.** `initiateSession` and `acceptSession`, including `pskTag`, checked before any ML-KEM work (a counted test asserts zero KEM operations for a bad tag).
5. **Ratchet, AEAD and the single-session state.** `encrypt`, `decrypt`, the founding-resend and `E2EE_SESSION_EXISTS` paths, the initiator rejecting any handshake, re-stamping and pruning.
6. **`KeyStore` and `withSession`,** with `pendingPrekeyDelete` crash recovery.
7. **Safety numbers v2 from the state, and report disclosure v3.**
8. **Removal sweep and docs:**
   - merge SPEC-2.0 into `SPEC.md` and delete `SPEC-2.0.md`;
   - rewrite `THREATMODEL.md` from SPEC-2.0 §18;
   - update the README quick start (it runs in CI), `SECURITY.md` and `CHANGELOG.md`;
   - set the version to `2.0.0`, but do not publish.
9. **Vectors** (SPEC-2.0 §19, including the negative ones), and the reference implementation.
10. _(Optional, if time allows.)_ A ProVerif model of the §6 handshake, with an oracle that reveals every X25519 private key. Prove that the session key stays secret, and that each side authenticates the other relative to the invite.

**Traps to avoid:**

- Never add a "KEM failed" error or log line. A bad ciphertext must surface only as `E2EE_DECRYPT_FAILED` on the first decrypt.
- Keep the RNG draw order exactly as in SPEC-2.0 §13. The test RNGs assert the purposes.
- `serializeState` must refuse a candidate, so the prekey's private key never reaches session storage.
- The prekey is deleted only after the session holding `pendingPrekeyDelete` is durable.
- `MAX_WIRE_BYTES` is 16,384. Record the exact worst case from `wire-size-v3.json` in SPEC §15.
- Keep `src/primitives.ts` the only module that imports noble. The ESLint rule enforces this.

**Done means:**

- every slice is merged to the feature branch, and `npm run verify` and `npm run mutation` pass;
- the reference implementation reproduces every vector;
- the docs describe only v3.

Report what was verified and what wasn't, and list any spec change you had to make, each with its reason. After that, the BRNR web app is the next session's job: it lives in `../brnr`, and its changes are listed in the plan's "Web" and "Server" sections.
