# brnr-e2ee 2.0 protocol specification

Status: implemented by brnr-e2ee 2.0.0. Suite `x25519-mlkem1024-chacha20poly1305-sha256-v3`. Every struct is `v: 3`.

**This protocol has had no independent security audit and no formal verification.** The owner decided on 2026-12-03 to ship 2.0 without the device measurement and the external audit (see §18).

This document is normative. It is written so that a second implementation can be built from it alone and match the library byte for byte; `scripts/ref/` is such an implementation, and CI checks that it agrees with the vectors (§19). The plan and the reasoning behind each 2.0 decision are in `docs/research/post-quantum.md` ("Final plan").

---

## 0. What changed from 1.x, in one list

Nothing from 1.x interoperates with 2.0: no 1.x message, bundle, key or state is accepted, and none is migrated.

Added:

- ML-KEM-1024 in the handshake (hybrid PQXDH, §6). Why 1024 and not 768: §3.1.
- **Invites** (§5): the responder's bundle is bound to the invite by a commitment `c`, and a pre-shared secret `psk` from the invite enters the handshake.
- ChaCha20-Poly1305 (IETF), with a 12-byte random nonce (§7.4).
- Safety numbers v2, computed from the session state (§11).

Removed (the reasons are in the repository's [docs/plans/pq-v3/PLAN.md](https://github.com/AshwinSathian/brnr-e2ee/blob/main/docs/plans/pq-v3/PLAN.md)):

- Suites v1 and v2.
- Ed25519, and with it account keys, signed device keys, `deviceBoxPkSig` and `spkSig`, the bundle signature check, and every pin of a signing key. Authentication now rests on the invite: the commitment `c` covers the responder, and `psk` covers the initiator.
- One-time prekeys, and the device-level replay set.
- Signed device lists, the device-link ceremony and the account identity.
- Several sessions per conversation: retirement, eviction, routing by `sid`, the conflict flow, and recovery and refresh (`RecoveryTrackerV1`). A conversation holds **one session for its whole life**; if the session is lost, the conversation is over (§8).
- `sid`, `handshakeDigest`, `acceptedHandshakes`, `pendingReplayRecords`, `lastUsedAt` and the idle TTL, and the limits that bounded them: `MAX_SESSIONS`, `MAX_ACCEPTED_HANDSHAKES`, `MAX_RECOVERIES_PER_DAY`, `RECOVERY_*`, `REFRESH_INTERVAL_MS`, `RETIRED_SESSION_TTL_MS`, `MAX_PENDING_RECORDS`, `MAX_DEVICES`, `MAX_SUITES` and `MAX_STABLE_ID_BYTES`.

Unchanged except for labels: the Double Ratchet KDF chain (§7), padding, the strict encodings (§3), JCS, the RNG rules, the report disclosure format apart from the nonce length, and the error discipline.

## 1. Conventions

- MUST, MUST NOT and SHOULD are used as in RFC 2119.
- `a ‖ b` is byte concatenation. `x[i..j]` is bytes `i` to `j−1`.
- `"text"` in a byte expression is the ASCII bytes of the text, without a terminator.
- `u16be(x)` and `u32be(x)` are unsigned big-endian integers of 2 and 4 bytes.
- `lp(x) = u16be(len(x)) ‖ x`. `len(x)` MUST be < 65,536.
- `0^n` is `n` zero bytes. `0xFF^n` is `n` bytes of `0xFF`.
- `B64u` is base64url (RFC 4648 §5) without padding.
- "Raw bytes" means the decoded bytes of a B64u value. Byte strings are compared as unsigned bytes, lexicographically, never as B64u text.
- In a byte expression, a key, nonce, digest, commitment, tag, `kemEk` or `kemCt` stands for its raw decoded bytes. Text fields (`conversationId`, `deviceId`, `suite`) enter as their UTF-8 bytes, never decoded.
- `now()` is the injected clock (`E2eeOptions.now`, default `new Date()`), in milliseconds since the Unix epoch.
- `kemEk` is an ML-KEM-1024 encapsulation key (1,568 bytes), `kemCt` an ML-KEM-1024 ciphertext (1,568 bytes), and `kemSeed` the 64-byte FIPS 203 key-generation seed `d ‖ z`.
- "X3DH §n" and "DR §n" cite the X3DH Key Agreement Protocol (revision 1) and the Double Ratchet Algorithm (revision 4), copied in `docs/specs/`.

## 2. Roles and scope

A **conversation** is between exactly two devices: the **responder** (in BRNR, the chat creator) and the **initiator** (in BRNR, the joiner).

- The responder makes an invite: a prekey, a bundle, a commitment `c` and a secret `psk`. It publishes the bundle and hands `c` and `psk` to the initiator outside the server, in BRNR through the invite link's fragment.
- The initiator verifies the bundle against `c`, then founds the session. It is the only side that ever founds one.
- The responder accepts exactly one founding handshake per conversation, and then deletes the prekey.

The library holds no storage and makes no network calls. Persistence goes through the `KeyStore` the caller implements (§10). Header encryption, sealed sender, multi-device, groups, key backup and key transparency are out of scope.

## 3. Primitives and encodings

| Role      | Primitive                                                | Implementation                                                              |
| --------- | -------------------------------------------------------- | --------------------------------------------------------------------------- |
| DH        | X25519 (RFC 7748)                                        | `@noble/curves/ed25519.js` `x25519`                                         |
| KEM       | ML-KEM-1024 (FIPS 203)                                   | `@noble/post-quantum/ml-kem.js` `ml_kem1024`, version 0.7.1, pinned exactly |
| AEAD      | ChaCha20-Poly1305 (RFC 8439), 12-byte nonce, 16-byte tag | `@noble/ciphers/chacha.js` `chacha20poly1305`                               |
| Hash      | SHA-256; SHA-512 for safety numbers only                 | `@noble/hashes/sha2.js`                                                     |
| MAC / KDF | HMAC-SHA256 (RFC 2104), HKDF-SHA256 (RFC 5869)           | `@noble/hashes/hmac.js`, `@noble/hashes/hkdf.js`                            |

`src/primitives.ts` is the only module that imports `@noble/*`. No other primitive is used. `HKDF(salt, ikm, info, L)` is RFC 5869 extract-then-expand with SHA-256.

- **ML-KEM `KeyGen(kemSeed)`** is FIPS 203 `ML-KEM.KeyGen_internal(d, z)`, with `d = kemSeed[0..32]` and `z = kemSeed[32..64]`. It returns `(kemEk, dk)`. `dk` exists only in memory, and is never serialised.
- **`Encaps(kemEk, m)`** is FIPS 203 `ML-KEM.Encaps_internal(kemEk, m)`, with `m` a 32-byte RNG draw. Before it runs, `kemEk` MUST pass the FIPS 203 §7.2 encapsulation-key check (length and modulus), else `E2EE_INVALID_KEY`.
- **`Decaps(dk, kemCt)`** is FIPS 203 `ML-KEM.Decaps_internal`. It never fails. A wrong ciphertext yields the implicit-rejection key, so the handshake derives a different `SK` and the first message fails with `E2EE_DECRYPT_FAILED`. Implementations MUST NOT detect or report a "KEM failure" any other way.
- **Copies.** Every byte array handed to a primitive is a fresh copy, so a caller cannot mutate it while the primitive runs (noble-post-quantum issue #58).
- **One parameter set.** `kemEk` and `kemCt` of any other length are rejected by the §3.2 length rule before any ML-KEM work, so an ML-KEM-768 or -512 key or ciphertext can never be substituted. There is no negotiation.
- **Constant time.** These comparisons run in constant time: the invite commitment (§5.3, §6.3 step 1), `pskTag` (§6.4 step 5), `verifySafetyNumberPayload` (§11) and the plaintext compare in report verification (§12). The AEAD tag is checked inside `@noble/ciphers`. The library makes no claim to zeroise memory: secrets pass through JS strings, which cannot be wiped (§18).

### 3.1 Why ML-KEM-1024

The suite first named ML-KEM-768 (NIST category 3). The owner moved it to ML-KEM-1024 (category 5) on 2026-12-03, before any release, for margin:

- On 2026-11-30 Anthropic published four papers on quantum attacks against structured (module) lattices, the problem family under ML-KEM and ML-DSA. The papers, the Cryptography Incident Review Group and Trail of Bits all say the attacks are not practical at ML-KEM parameter sizes, and no faster classical attack was reported. The results lower long-term confidence in structured lattices; they do not break ML-KEM-768.
- 2.0 has no PQ ratchet and no algorithm agility inside a suite (§17), so a later move costs a new major version and a new suite for every conversation. Taking the larger set now is cheaper than that.
- Signal's PQXDH and CNSA 2.0 also use ML-KEM-1024.
- **Cost:** +384 bytes for `kemEk` and +480 bytes for `kemCt`, raw. That is about +512 base64url characters per bundle and +640 per founding message, which still fits `MAX_WIRE_BYTES` (§15). Each ML-KEM operation is about 1.5× slower: 15-19 ms against 10-13 ms per operation under `--jitless` V8 on an Apple M4 Pro, 0.2-0.3 ms for both with the JIT (§18). The prekey is unchanged: it stores the 64-byte seed.
- **What it does not change:** the hybrid. If ML-KEM fails outright, `SK` still rests on the three X25519 terms (§6.2), and authentication never rested on ML-KEM (§5.3, §6.1).

### 3.2 base64url and fixed lengths

Every rule in §3.2-§3.9 is checked on input. A failure raises the code given; nothing is defaulted.

- Decoding MUST reject padding, characters outside `[A-Za-z0-9_-]`, and any string that does not re-encode to itself. That rules out non-zero trailing bits.
- Fixed-length fields MUST decode to exactly the stated length: X25519 keys 32, `kemEk` 1,568, `kemCt` 1,568, `kemSeed` 64, `psk` 32, commitment 32, `pskTag` 32, nonce 12, digests 32. The length is checked on the string before decoding: a field of `n` bytes MUST be exactly `ceil(4n / 3)` characters, which for a canonical string is equivalent.
- Failure → `E2EE_INVALID_INPUT` for wire structs and parameters, `E2EE_INVALID_STATE` for state. A key field of the wrong decoded length is such a failure. `E2EE_INVALID_KEY` is raised only by the all-zero X25519 check and the `kemEk` check (§3.3).

### 3.3 Keys

- **X25519 public keys** are 32 bytes and MUST be canonical: bit 255 is clear and the little-endian `u` is below `p = 2^255 − 19`. RFC 7748 masks bit 255 and reduces `u`, so a non-canonical key computes the same DH as its canonical form but hashes differently. This is an encoding rule, checked when the key is decoded: every identity, prekey and bundle box key, the handshake keys `initiatorBoxPk` and `initiatorEphPk`, the state's `selfBoxPk` and `peerBoxPk`, and every ratchet key (`header.dh`, `dhs.pk`, `dhr`, `prevRemoteDh`, `skipped[].dh`). Failure → `E2EE_INVALID_INPUT` (wire or parameter) or `E2EE_INVALID_STATE` (state, key pairs), as for a wrong length (§3.2); `verifyBundle` returns `false`.
- An X25519 result that is all zero → `E2EE_INVALID_KEY`. This rejects low-order peer keys.
- **`kemEk`** is checked with the FIPS 203 §7.2 encapsulation-key check wherever it is decoded, which is in a bundle (§5.2), and again before `Encaps` (§3). A failure → `E2EE_INVALID_KEY`.
- **Private keys** are 32 bytes. An X25519 private key is the scalar before clamping. The ML-KEM private key is never stored: a prekey holds `kemSeed`, and `dk` is recomputed from it (§5.1).

### 3.4 Identifiers

Opaque ids are 1 to 128 bytes matching `^[A-Za-z0-9._:-]+$`: `conversationId`, `deviceId`, `senderDeviceId`, `recipientDeviceId`, `selfDeviceId`, `peerDeviceId` and `envelopeId`.

### 3.5 Integers

- Integers are JSON numbers that are safe integers. `-0` is not an integer anywhere: state → `E2EE_INVALID_STATE`, wire → `E2EE_INVALID_INPUT` (§3.8 rule 4), `canonicalJson` → `E2EE_INVALID_INPUT`.
- `prekeyId` is in `[1, 2^31−1]`.
- `n`, `pn` and state counters (`ns`, `nr`, `pn`, the `n` of a skipped key) are in `[0, 2^31−1]`.
- A **received** `n` MUST be ≤ 2^31−2, so `Nr = n + 1` always fits. A received `pn` MUST be ≤ 2^31−1 (a sender's `PN` can reach 2^31−1).

### 3.6 Timestamps

A timestamp is a string matching `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$` that also satisfies all of these:

- year in [2000, 9999];
- month in [1, 12];
- day valid for the month, with Gregorian leap years;
- hour in [0, 23], minute in [0, 59], second in [0, 59] (no leap second);
- `new Date(ms).toISOString() === s`, where `ms` is the parsed value.

Implementations MUST NOT rely on `Date.parse`: they take the fields from the pattern above, compute `ms` with `Date.UTC` (or equivalent), check the year bounds, and require the exact round trip. `ms(s)` is that integer, always ≥ 0. Failure → `E2EE_INVALID_INPUT` (wire) or `E2EE_INVALID_STATE` (state).

### 3.7 Canonical JSON (JCS)

`JCS(x)` is RFC 8785, restricted to:

- objects, arrays and strings;
- integers in [0, 2^31−1].

Object keys are sorted by UTF-16 code units. Properties whose value is `undefined` are omitted. `null`, booleans, non-integers and negative numbers are not allowed in any hashed or authenticated value. Every string has already passed its field's rule, so lone surrogates cannot occur. Output is the UTF-8 encoding of the JCS text. The library exports `canonicalJson(value)` for servers.

### 3.8 Strict objects

Every wire and state struct is parsed with a strict schema: no unknown keys, all required keys present, correct types. Checks run in this order, and the first failure wins:

0. the input is not a JSON object → `E2EE_INVALID_INPUT` (wire) or `E2EE_INVALID_STATE` (state);
1. top-level `v` missing or not 3 → `E2EE_UNSUPPORTED_VERSION`;
2. the `v` of the nested handshake (a message's `handshake`, a state's `founding`) not 3 → `E2EE_UNSUPPORTED_VERSION`;
3. the `suite` of a message or a bundle other than `x25519-mlkem1024-chacha20poly1305-sha256-v3` → `E2EE_UNSUPPORTED_SUITE`;
4. anything else → `E2EE_INVALID_INPUT` for wire structs (with `details.path`), `E2EE_INVALID_STATE` for state.

- **Rules 2 and 3.** Rule 3 fires for any present value other than the suite, including non-strings; an absent `suite` fails rule 4. A nested handshake (an object) without `v` fails rule 2. The AD has no `v`.
- **State suite.** A stored state with another `suite` fails rule 4 (`E2EE_INVALID_STATE`), not rule 3: state never comes from the wire, so it is corrupt, not from a newer peer.
- **Key pairs are state.** Key-pair structs passed to the library (`self`, `device`, `prekey`, and the value `lookupPrekey` returns) count as state.
- **Bounds.** Every array in a wire or state struct has an upper bound, checked by its schema before its elements.
- **Received counters.** `parseMessage` checks `n ≤ 2^31−2` and `pn ≤ 2^31−1` (§3.5) as part of rule 4, together with the ciphertext length rule (§7.5).
- **Size.** `parseMessage` also enforces `len(JCS(message)) ≤ MAX_WIRE_BYTES`, after rule 4.
- **Nested structs:** `header`, `ad` and `handshake` in a message; `founding`, `pending`, `dhs` and each `skipped` group in a state.
- **String input.** `parseMessage` and `parseBundle` accept a parsed object or its JSON text. Text longer than `MAX_WIRE_BYTES` UTF-16 code units is refused with `E2EE_INVALID_INPUT` before `JSON.parse`. A string's UTF-16 length never exceeds its UTF-8 byte length, so no text within the limit is refused. Other text is parsed with `JSON.parse` first; a syntax error → `E2EE_INVALID_INPUT`. Object input keeps the checks above: `parseMessage` measures `len(JCS)` after the parse, and a bundle has no size limit beyond its fixed field lengths.

### 3.9 Parameters, callbacks and the clock

- **Parameter order.** Before its numbered steps, each function validates its plain parameters in signature order. Key-pair structs (`self`, `device`, `prekey`) → `E2EE_INVALID_STATE`. Ids, keys, integers, strings and byte arrays → `E2EE_INVALID_INPUT`. Wire structs (`message`, `peerBundle`, `bundle`) are parsed where their step says. `encrypt` and `decrypt` parse `state` in their first step, before the message; `decrypt` accepts a candidate there (§9.2). `withSession` validates `conversationId`, `fn` and the store before taking the lock (§10).
- **Callbacks.** An exception thrown by `lookupPrekey` or `now` is caller code and propagates unchanged, as in §10. An exception thrown by `rng` → `E2EE_RNG_UNAVAILABLE`.
- **Clock.** A function that reads the clock (`generatePrekey`, `initiateSession`, `acceptSession`, `encrypt`, `decrypt`, `inspectSession`) reads it once, at its start, before any parameter validation. If `now()` does not return a `Date` whose `toISOString()` passes §3.6 → `E2EE_INVALID_INPUT`.
- **Boolean verifiers.** `verifyBundle`, `verifySafetyNumberPayload` and `verifyReportDisclosureItem` never throw on any argument: a malformed or hostile argument (a throwing getter or Proxy) gives `false`. `verifyBundle` and `verifyReportDisclosureItem` let an error that is not an `E2eeError` propagate, because only a library bug raises one; `verifySafetyNumberPayload` calls nothing but byte comparisons, so any throw there comes from reading an argument and gives `false`.
- **Caller mistakes.** A callback, `now` or `fn` that is not a function → `E2EE_INVALID_INPUT`. A malformed `expectedAd` → `E2EE_AD_MISMATCH`. `fn` returning a non-object → `E2EE_INVALID_INPUT`. A getter or Proxy on caller input that throws while being read → `E2EE_INVALID_INPUT` for wire structs and parameters, `E2EE_INVALID_STATE` for state.
- **Undefined-valued properties.** Strict parsing rejects an explicitly `undefined` property on a wire or state object. The JCS rule that omits them (§3.7) applies only to `canonicalJson` output.
- **Plain objects.** A plain object has the prototype `Object.prototype` or `null`; `Map`, `Date` and class instances are not plain objects. This applies to `canonicalJson`, to the `fn` result in §10, and to §3.8 rule 0 for every wire and state struct, including nested ones. A nested struct that is not plain → the struct's §3.8 error code.
- **Reading parameters.** A getter that throws while the parameters object itself is read → `E2EE_INVALID_INPUT`, whatever the field; a throw inside a key-pair struct → `E2EE_INVALID_STATE`. An `rng` that is not a function → `E2EE_RNG_UNAVAILABLE` (§13). `opts.dangerouslyAllowTestRng` is read with `rng` and `now`; only the value `true` opts in (§13). In `E2eeOptions`, an `rng` or `now` that is `undefined` or `null` means absent, so the default applies; `opts` that is not `undefined`, `null` or an object → `E2EE_INVALID_INPUT`.
- **`fn` results.** A getter or Proxy trap that throws while `withSession` reads the object `fn` returned is caller code and propagates unchanged, like any error thrown by `fn` (§10).
- **`canonicalJson`** also rejects sparse arrays and nesting deeper than 32 levels (`E2EE_INVALID_INPUT`).
- `buildReportDisclosure` requires at least one item, else `E2EE_INVALID_INPUT`.

## 4. Labels

Every label is ASCII. Changing any label is a new suite.

| Label             | Used in                                  |
| ----------------- | ---------------------------------------- |
| `e2ee/s3/invite`  | invite commitment `c` (§5.3)             |
| `e2ee/s3/psk-tag` | handshake tag key (§6.1)                 |
| `e2ee/s3/x3dh`    | handshake KDF info prefix (§6.2)         |
| `e2ee/s3/rk`      | `KDF_RK` info (§7.1)                     |
| `e2ee/s3/mk`      | message-key expansion info prefix (§7.3) |
| `e2ee/s3/fp-id`   | safety-number identity digest (§11)      |

No label is a prefix of another. Every top-level KDF, MAC and commitment input starts with a distinct label. Inner digests (`SHA-256(kemEk)`, `SHA-256(kemCt)`, `responderPrekeyDigest`, `adHash`) and the KDF_CK inputs `0x01` and `0x02` carry no label; each is used only at a fixed position inside a labelled input.

## 5. Keys, prekeys, bundles and invites

### 5.1 Key structs

```ts
DeviceIdentity { v: 3; deviceId; boxPk: B64u; boxSk: B64u }                  // X25519
Prekey         { v: 3; conversationId; prekeyId; pk: B64u; sk: B64u; kemSeed: B64u; psk: B64u; createdAt }
```

- `generateIdentity(deviceId)` validates `deviceId` (an identifier, §3.4), else `E2EE_INVALID_INPUT`. It draws one `seed` of 32 bytes: `boxSk = seed`, `boxPk = x25519.getPublicKey(seed)`.
- `generatePrekey({ conversationId, prekeyId })` validates `conversationId` (an identifier, §3.4), then `prekeyId` (§3.5), else `E2EE_INVALID_INPUT` with no draws. It copies `conversationId` into the record and draws, in order:
  1. `seed` 32 for the X25519 half: `sk = seed`, `pk = x25519.getPublicKey(seed)`;
  2. `kem-seed` 64: `kemSeed`;
  3. `psk` 32.

  If `seed` equals `psk`, or the two halves of `kemSeed` are equal → `E2EE_RNG_UNAVAILABLE` (§13).

  `createdAt = now()`, as a §3.6 timestamp.

- A `Prekey` holds no `kemEk`. The library recomputes it with `KeyGen(kemSeed)` whenever it needs it. This keeps a stored prekey at most 469 bytes of JSON (a 128-byte `conversationId` and the largest `prekeyId`), below BRNR mobile's 2,048-byte secret-store cap.
- **A prekey belongs to one conversation, and the library enforces it.** `createInvite` and `acceptSession` refuse a prekey whose `conversationId` is not theirs. Without this, the holder of one invite could found any other unfounded conversation of the same device: the commitment is a hash of public data and the attacker knows that invite's `psk`, so the `pskTag` and `SK` checks pass for any `conversationId` (security review 2026-12-04). Consumers also MUST NOT use a prekey for a second conversation, MUST NOT rotate it while its conversation lives, and MUST NOT reuse a `prekeyId` on a device (§16).

### 5.2 Bundle

```ts
Bundle { v: 3; suite; deviceId; boxPk; prekeyId; prekeyPk; kemEk }
```

- `buildBundle({ device, prekey })` copies the fields, and computes `kemEk = KeyGen(prekey.kemSeed).kemEk`. It costs one ML-KEM keygen.
- `parseBundle(raw)` is a strict parse (§3.8) plus the key checks of §3.3, in that order. There is no signature to verify.
- A server can store and serve a bundle, but cannot vouch for it. **Only the commitment authenticates a bundle.**

### 5.3 Invite commitment and `psk`

```
c = SHA-256("e2ee/s3/invite" ‖ lp(UTF-8(conversationId)) ‖ lp(UTF-8(bundle.deviceId)) ‖ bundle.boxPk
            ‖ u32be(bundle.prekeyId) ‖ bundle.prekeyPk ‖ SHA-256(bundle.kemEk) ‖ lp(UTF-8(bundle.suite)))
```

- `createInvite({ conversationId, bundle, prekey })` returns `{ commitment: b64u(c), psk: prekey.psk }`. It checks that `prekey.conversationId == conversationId`, then that `bundle` was built from `prekey` (equal `prekeyId` and `prekeyPk`, then equal `kemEk` with `KeyGen(prekey.kemSeed)`, one ML-KEM keygen), else `E2EE_INVALID_INPUT`. The parameters are validated in order: `conversationId`, then `bundle` (wire), then `prekey` (state). The `kemEk` check stops a consumer from committing to a bundle whose ML-KEM key was swapped, for example in a copy fetched back from the server: the initiator would encapsulate to a key the responder can't decapsulate, and the conversation would fail at its first message.
- `verifyBundle({ conversationId, bundle, commitment })` returns true iff `conversationId` is an identifier, `commitment` is base64url of 32 bytes, `bundle` parses, and its `c` equals `commitment`, compared in constant time. It never throws on any input: every `E2eeError` becomes `false`. An error that is not an `E2eeError` can only come from a bug in the library, and it propagates rather than being reported as a bad bundle.
- **The invite is a bearer secret.** Anyone who holds `commitment` and `psk` can found the session. Consumers deliver both outside the server: in BRNR, in the URL fragment of the invite link. They never send `psk` to the server, and never log it.
- A conversation joined without the invite, for example by a typed code, has no `c` or `psk`, so **it cannot be founded**. That is deliberate: such a join would have no authentication.

## 6. Handshake (hybrid PQXDH)

### 6.1 Handshake struct

```ts
Handshake { v: 3; initiatorBoxPk: B64u; initiatorEphPk: B64u; prekeyId: number; kemCt: B64u; pskTag: B64u /* 32 bytes */ }

tagKey = HKDF(salt = 0^32, ikm = psk, info = "e2ee/s3/psk-tag", L = 32)
pskTag = HMAC-SHA256(tagKey, lp(UTF-8(conversationId)) ‖ initiatorBoxPk ‖ initiatorEphPk ‖ u32be(prekeyId) ‖ SHA-256(kemCt))
```

`pskTag` lets the responder reject a founding message from anyone without the invite with two hashes, **before** it spends an ML-KEM keygen and a decapsulation, which take tens of milliseconds on a low-end phone. Without the tag, a server could keep a creator's phone busy by flooding it with forged handshakes. The tag adds no security beyond `psk` in the KDF; it exists for cost.

The tag covers the handshake, not the message body. A server that relays a genuine founding message holds a valid handshake, and can resend it with other headers or ciphertexts: each copy costs the responder one keygen and one decapsulation, then fails with `E2EE_DECRYPT_FAILED` and stores nothing. This lasts only until the genuine message is accepted, after which the conversation has a state, so every copy goes to `decrypt` against it (§8) with no ML-KEM work. It is a denial of service by the party that can already drop every message, so the library does not cache `SK` across calls to stop it.

The initiator's device id is `ad.senderDeviceId` (§7.3). The responder's identity is bound through the KDF `info`, not through handshake fields.

### 6.2 Shared secret

`A` is the initiator and `B` the responder. `IK_A` is `self.boxPk`, `EK_A` is the ephemeral key, `IK_B` is `bundle.boxPk`, and `SPK_B` is `bundle.prekeyPk`.

```
DH1 = X25519(IK_A.sk, SPK_B)     DH2 = X25519(EK_A.sk, IK_B)     DH3 = X25519(EK_A.sk, SPK_B)
(kemCt, SS) = Encaps(kemEk, m)                                   (responder: SS = Decaps(dk, kemCt))

ikm  = 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 ‖ SS ‖ psk
info = "e2ee/s3/x3dh" ‖ lp(UTF-8(conversationId)) ‖ lp(UTF-8(A.deviceId)) ‖ IK_A ‖ lp(UTF-8(B.deviceId)) ‖ IK_B
       ‖ u32be(prekeyId) ‖ SPK_B ‖ SHA-256(kemEk) ‖ SHA-256(kemCt)
SK   = HKDF(salt = 0^32, ikm, info, L = 32)
```

The responder computes the mirror values: `DH1 = X25519(SPK_B.sk, IK_A)`, `DH2 = X25519(IK_B.sk, EK_A)`, `DH3 = X25519(SPK_B.sk, EK_A)`. Each DH output is checked (§3.3: an all-zero result → `E2EE_INVALID_KEY`). `Encode(PK)` (X3DH §2.1) is the raw 32-byte X25519 key, with no type byte. What each input binds:

- `psk` means only an invite holder can derive `SK`. This authenticates the initiator to the responder, even against an adversary who knows every X25519 private key.
- `SHA-256(kemEk)` and `SHA-256(kemCt)` bind the KEM public key and ciphertext, so the security does not rest on ML-KEM's binding properties (plan, attack 3).
- `conversationId` and both identities in `info` give the two sides different keys unless they agree on all of them. This defends against unknown-key-share, where both sides hold the same key but disagree about which devices they are talking to.

### 6.3 `initiateSession({ conversationId, self, peerBundle, commitment, psk })`

1. Parse `peerBundle`. Then check `verifyBundle({ conversationId, bundle: peerBundle, commitment })`, else `E2EE_IDENTITY_MISMATCH`. Nothing else in the handshake happens before this check. As for any function (§3.9), the plain parameters are validated first in signature order: a `commitment` or `psk` that is not base64url of 32 bytes → `E2EE_INVALID_INPUT`, so `E2EE_IDENTITY_MISMATCH` means a well-formed commitment that does not match.
2. `peerBundle.boxPk ≠ self.boxPk`, else `E2EE_INVALID_INPUT` (reflection).
3. Draw `ek` 32, then `encaps` 32 (`m`), then `dhs` 32. Equal `ek` and `dhs` → `E2EE_RNG_UNAVAILABLE`.
4. Compute `(kemCt, SS)` and `SK` (§6.2).
5. `handshake = { v: 3, initiatorBoxPk: self.boxPk, initiatorEphPk: EK_A.pk, prekeyId, kemCt, pskTag }`, with `pskTag` per §6.1.
6. Return a new state (§9):
   - `role = "initiator"`, `founding = handshake`, `pending = { createdAt: now }`, `createdAt = now`;
   - `selfDeviceId = self.deviceId`, `peerDeviceId = peerBundle.deviceId`;
   - `responderPrekeyDigest = SHA-256(u32be(prekeyId) ‖ prekeyPk ‖ SHA-256(kemEk))`;
   - ratchet initialised per §7.2.

There is no `existing` parameter. A conversation that already has a state never founds again.

### 6.4 `acceptSession({ conversationId, self, message, lookupPrekey })`

Inside `withSession`, the caller pre-loads `prekey = await store.getPrekey(message.handshake.prekeyId)` and passes a synchronous `lookupPrekey`. The checks run in this order:

1. Strict parse of `message`. `message.handshake` must be present, else `E2EE_HANDSHAKE_REQUIRED`.
2. `ad.conversationId == conversationId` and `ad.recipientDeviceId == self.deviceId`, else `E2EE_AD_MISMATCH`.
3. `initiatorBoxPk ≠ self.boxPk`, else `E2EE_INVALID_INPUT` (reflection).
4. `lookupPrekey(prekeyId)` returns a prekey, else `E2EE_PREKEY_UNKNOWN` (`undefined` and `null` both mean nothing). The prekey is parsed as state (§3.8). Its `prekeyId` must equal the requested id, and `pk == x25519.getPublicKey(sk)`, else `E2EE_INVALID_STATE`. Its `conversationId` must equal `conversationId`, else `E2EE_PREKEY_UNKNOWN`: the device has no prekey with that id for this conversation. The `prekeyId` and `pk` checks come first, so a record failing both gives `E2EE_INVALID_STATE`.
5. Recompute `pskTag` with `prekey.psk` and compare in constant time, else `E2EE_DECRYPT_FAILED`. No ML-KEM work happens before this step.
6. `(kemEk, dk) = KeyGen(prekey.kemSeed)`. `SS = Decaps(dk, kemCt)`. Compute `SK` with `psk = prekey.psk` (§6.2).
7. Return a **candidate** state:
   - `role = "responder"`, `founding = message.handshake`, `selfDeviceId = self.deviceId`, `peerDeviceId = ad.senderDeviceId`, `pendingPrekeyDelete = prekeyId`, `createdAt = now`;
   - the same `responderPrekeyDigest` as the initiator computes;
   - ratchet initialised per §7.2.

   A candidate cannot be encrypted with or serialised (`E2EE_INVALID_STATE`) until a `decrypt` on it succeeds. The prekey's private keys therefore reach storage only inside the prekey record, which is deleted once the session is durable (§10).

There is no pin parameter: `psk` authenticates the initiator. A wrong `psk`, wrong keys or a wrong `kemCt` all surface as `E2EE_DECRYPT_FAILED` on the first decrypt. That is one code for every forgery.

## 7. Double Ratchet

### 7.1 KDFs

```
KDF_RK(rk, dh_out) = HKDF(salt = rk, ikm = dh_out, info = "e2ee/s3/rk", L = 64), split 32 | 32
KDF_CK(ck)         = (ck' = HMAC-SHA256(ck, 0x02), mk = HMAC-SHA256(ck, 0x01))
```

`KDF_RK` returns `(out[0..32], out[32..64])` as the new root key and chain key. Calling `KDF_CK` without a chain key is an error that ends processing (DR §7.2); see §7.7 step 4.0.

### 7.2 Initialisation

`keypair(x)` is the X25519 key pair with `sk = x` and `pk = x25519.getPublicKey(x)`.

- **Initiator:**
  - `DHs = keypair(dhs)`, `DHr = SPK_B`;
  - `(RK, CKs) = KDF_RK(SK, X25519(DHs.sk, DHr))`;
  - `CKr = none`, `Ns = Nr = PN = 0`.
- **Responder:**
  - `DHs = (SPK_B.pk, SPK_B.sk)`, `DHr = none`, `RK = SK`;
  - `CKs = CKr = none`, `Ns = Nr = PN = 0`.

The responder's first decrypt runs a DH ratchet step that replaces `DHs`, so a persisted responder state never holds the prekey's private key.

### 7.3 Header, AD and message key

```ts
MessageHeader   { dh: B64u; pn: number; n: number }
AssociatedData  { conversationId; senderDeviceId; recipientDeviceId }
MessageV3       { v: 3; suite; header; nonce: B64u /* 12 bytes */; ciphertext: B64u; ad; handshake?: Handshake }

adHash = SHA-256(JCS(ad) ‖ IK_A ‖ IK_B)                  (IK_A initiator box key, IK_B responder box key)
mk'    = HKDF(salt = 0^32, ikm = mk, info = "e2ee/s3/mk" ‖ adHash, L = 32)
aad    = JCS({ v, suite, ad, header, handshake? })        (handshake only when present)
ciphertext = ChaCha20-Poly1305.seal(key = mk', nonce, pad(p), aad)
```

- `header.dh` is the sender's `DHs.pk`. `recipientDeviceId` is the device the message is for: the sender's `peerDeviceId`.
- Each side takes `IK_A` and `IK_B` from its state by `role` (§9.1).
- `aad` uses the message's own fields, so a report verifier can rebuild it from the message alone (§12).
- `mk'` is the `messageKey` returned by `decrypt`.

### 7.4 Nonce

`nonce = rng(12, "nonce")`, drawn fresh for every message. `mk'` is unique per message, so the nonce is not what carries security. The random nonce exists so that a state rollback (§18) cannot repeat a `(key, nonce)` pair with a different plaintext. **A nonce derived from `mk'` is forbidden.**

### 7.5 Padding

Buckets are `[64, 128, 256, 512, 1024, 2048, 4096, 8196]`.

- `pad(p) = u32be(len(p)) ‖ p ‖ 0^(B − 4 − len(p))`, where `B` is the smallest bucket ≥ `4 + len(p)`.
- `len(p) > 8192` → `E2EE_PLAINTEXT_TOO_LARGE`.
- **Unpad:** `len ≤ B − 4`, every padding byte is `0x00`, and `B` is the smallest bucket ≥ `4 + len`. Otherwise → `E2EE_INVALID_PADDING` (after AEAD success).
- **Wire check:** the decoded ciphertext length is `B + 16` for some bucket `B`, else `E2EE_INVALID_INPUT`. This is checked before any crypto, and on the string length (`ceil(4(B + 16) / 3)` characters) before decoding, so an oversized ciphertext costs nothing to reject.

### 7.6 `encrypt({ state, plaintext, ad })`

`plaintext` is a `Uint8Array`, else `E2EE_INVALID_INPUT` (§3.9).

1. Parse `state` (§9.2; a candidate fails here).
   1a. `len(plaintext) > 8192` → `E2EE_PLAINTEXT_TOO_LARGE`.
2. `JCS(ad)` must equal `JCS({ conversationId: state.conversationId, senderDeviceId: state.selfDeviceId, recipientDeviceId: state.peerDeviceId })`, else `E2EE_AD_MISMATCH`.
3. If `CKs` is absent → `E2EE_INVALID_STATE`. Only a candidate lacks it, and step 1 already refuses a candidate.
4. If `Ns == 2^31−1` → `E2EE_INVALID_STATE`.
5. `(CKs, mk) = KDF_CK(CKs)`.
6. `header = { dh: DHs.pk, pn: PN, n: Ns }`, then `Ns += 1`.
7. `nonce = rng(12, "nonce")`. The message's `suite` is the v3 suite. If `pending` is set (initiator only), attach `handshake = founding`. Compute `aad` and seal (§7.3).
8. Apply §9.3. Return `{ state, message }`. The caller persists the state **before** sending (§10, §16 item 2).

### 7.7 `decrypt({ state, message, expectedAd })`

The input state is never mutated, and every failure leaves it unchanged. `state` is parsed first (§3.9), with the candidate exception of §9.2.

1. Strict parse of `message` (`parseMessage`: §3.8 rules 0-4, including the ciphertext length rule of §7.5 and the received-counter rules of §3.5, then `MAX_WIRE_BYTES`).
2. `JCS(message.ad) == JCS(expectedAd)`, `expectedAd.conversationId == state.conversationId`, `expectedAd.senderDeviceId == state.peerDeviceId` and `expectedAd.recipientDeviceId == state.selfDeviceId`, else `E2EE_AD_MISMATCH`.
3. If `message.handshake` is present:
   - if `state.role` is `"initiator"` → `E2EE_INVALID_INPUT`, because a responder never founds;
   - if `JCS(message.handshake) ≠ JCS(state.founding)` → `E2EE_SESSION_EXISTS`, because the conversation already has its one session. The consumer drops the message and keeps the conversation (§8): anyone can cause this code.
4. Double Ratchet (DR §3.5), with `dh`, `pn` and `n` from the header and skipped keys keyed by `(dh, n)`: 0. If `dh == DHr` and `CKr` is none → `E2EE_DECRYPT_FAILED`.
   1. If `(dh, n)` is a stored skipped key, take its `mk` and go to step 5. (A key older than `SKIPPED_KEY_TTL_MS` stays usable until a commit prunes it; the TTL is enforced only by §9.3.)
   2. Else if `dh == DHr` and `n < Nr` → `E2EE_DUPLICATE_MESSAGE`.
   3. Else if `dh` is in `prevRemoteDh`, or `dh ≠ DHr` and `skipped` has a group for `dh` → `E2EE_DUPLICATE_MESSAGE` (a reused ratchet key).
   4. Else if `dh ≠ DHr`:
      - if `pn − Nr ≤ MAX_SKIP`, `skip(pn)`. Otherwise `skip` is not run and no key of the old receiving chain is derived or stored: those messages (more than `MAX_SKIP` of them) are lost. This also holds when there is no receiving chain yet (a responder's first decrypt), and `pn ≤ Nr` skips nothing. Failing instead would leave every later chain unreadable as well, because each new chain's `pn` repeats the gap, so a peer that truly lost more than `MAX_SKIP` messages could never be heard again (decision review 2026-12-04). A late copy of an abandoned message is `E2EE_DUPLICATE_MESSAGE` while its `dh` is in `prevRemoteDh`, and `E2EE_DECRYPT_FAILED` after, through a new DH ratchet whose open fails;
      - DH ratchet: push `DHr` (if set) onto `prevRemoteDh` (FIFO, 64); `PN = Ns`; `Ns = Nr = 0`; `DHr = dh`;
      - `(RK, CKr) = KDF_RK(RK, X25519(DHs.sk, DHr))`;
      - `DHs = keypair(dhs)`, with a fresh `dhs` draw;
      - `(RK, CKs) = KDF_RK(RK, X25519(DHs.sk, DHr))`.
   5. `skip(n)`. Then `(CKr, mk) = KDF_CK(CKr)` and `Nr += 1`.

   `skip(until)`: if `until − Nr > MAX_SKIP` (1,000) → `E2EE_SKIP_TOO_LARGE`. If `CKr` is none, return; there is no chain to skip in, as in DR §3.5. Otherwise, while `Nr < until`: `(CKr, mk) = KDF_CK(CKr)`, store `(DHr, Nr) → (mk, now)`, and `Nr += 1`. So `n − Nr > MAX_SKIP` on the current chain (step 4.5) is `E2EE_SKIP_TOO_LARGE`.

5. Compute `mk'` (§7.3), open with `aad` → `E2EE_DECRYPT_FAILED` on failure. Unpad → `E2EE_INVALID_PADDING`.
6. Commit: delete the used skipped key (if any), clear `pending`, and apply §9.3. Return `{ state, plaintext, messageKey: mk' }`.

**Replay rule.** A replay inside the retained window gives `E2EE_DUPLICATE_MESSAGE` before the AEAD. The window is `Nr`, the skipped keys, and the 64 previous remote ratchet keys in `prevRemoteDh`. Outside the window a replay fails with `E2EE_DECRYPT_FAILED`. A replayed founding message routes to the existing session and is a duplicate. No replay changes state.

## 8. One session per conversation

- A conversation has at most one state, and a state has exactly one session.
- **Nothing re-founds a session.** Only local events end the conversation:
  - a device loses its state, or its state is unreadable (`E2EE_INVALID_STATE` from `parseState`);
  - the consumer's own rule, for example no successfully decrypted message for a period the consumer chooses.

  The consumer then shows that the conversation can't continue, and offers a new invite.

- **An error from `decrypt` or `acceptSession` drops that one message and nothing else.** `E2EE_SESSION_EXISTS`, `E2EE_SKIP_TOO_LARGE`, `E2EE_DUPLICATE_MESSAGE` and `E2EE_DECRYPT_FAILED` are all raised before or instead of authentication, so anyone who can post a message can cause them: a copy of a genuine message with one handshake character changed gives `E2EE_SESSION_EXISTS`, and a fresh `dh` with `n = 5000` gives `E2EE_SKIP_TOO_LARGE`. If they ended the conversation, one forged message would end it for good, which is worse than dropping messages (crypto review 2026-12-04). The state is unchanged by any failed call, so later genuine messages still decrypt.
- The library gives no recovery signals. A peer that really did skip more than `MAX_SKIP` messages leaves the rest of that chain undecryptable, and the conversation heals at the peer's next ratchet step (§7.7 step 4), which follows the next message the peer receives.
- **Consumer timeout (recommended):** end a conversation when the device has sent at least one message since its last successful decrypt and that decrypt is more than 7 days old. A timer that counts only successful decrypts cannot be reset by forged traffic, and a quiet conversation in which nobody writes never ends by it. A device wall-clock jump can fire it early; that is the consumer's choice to accept, since nothing re-founds.
- **Liveness.** A responder whose prekey is gone (it accepted, then lost the state) fails with `E2EE_PREKEY_UNKNOWN` on any new founding attempt. A hostile server can drop messages, which it always could, but it cannot force re-initiations, because nothing re-founds.
- **Consumer rule:** the responder's client sends one control message as soon as it accepts. That ends the initiator's `pending` phase, so later messages stop carrying the 2.3 KB handshake.

## 9. Session state (`v: 3`)

### 9.1 Schema

Fields are JSON. Keys are B64u, and timestamps follow §3.6.

```ts
SessionStateV3 {
  v: 3; suite; role: "initiator" | "responder";
  conversationId; selfDeviceId; peerDeviceId; selfBoxPk: B64u; peerBoxPk: B64u;
  responderPrekeyDigest: B64u;                    // §6.3, for safety numbers
  founding: Handshake;
  pending?: { createdAt };                         // initiator only, until its first decrypt
  rk: B64u; dhs: { pk: B64u; sk: B64u }; dhr?: B64u; cks?: B64u; ckr?: B64u;
  ns; nr; pn; prevRemoteDh: B64u[] /* ≤ 64 */;
  skipped: Array<{ dh; keys: Array<[n: number, mk: B64u, storedAt: string]> }>;   // ≤ MAX_SKIPPED_KEYS in total
  pendingPrekeyDelete?: number;                    // responder only, until withSession flushes it
  createdAt;
}
```

- **`IK_A` and `IK_B`:** if `role` is initiator, `IK_A = selfBoxPk` and `IK_B = peerBoxPk`; otherwise the reverse.
- **Device ids:** `selfDeviceId` is `self.deviceId`. `peerDeviceId` comes from the bundle (`peerBundle.deviceId`) for the initiator, and from `message.ad.senderDeviceId` for the responder.
- **Array order.** `prevRemoteDh` is kept in insertion order: append at the end, and FIFO overflow removes index 0. In `skipped`, groups are sorted by `dh` raw bytes and keys by `n`, and a group with no keys left is removed.
- `encrypt` and `decrypt` apply §9.3 to the state they return.

### 9.2 Invariants

- `serializeState(state)` is `JCS(state)` as a string.
- `parseState(text)` takes that string. It is a strict parse (§3.8) plus the invariants below; a value that is not a string, or not JSON, fails rule 0. A state whose `v` is not 3, including one from an earlier version, → `E2EE_UNSUPPORTED_VERSION`.

`parseState` and `serializeState` enforce these. A failure → `E2EE_INVALID_STATE`.

- `founding.initiatorBoxPk` equals `selfBoxPk` for an initiator, and `peerBoxPk` for a responder. `selfBoxPk ≠ peerBoxPk`.
- `pending` and role initiator, or no `pending`. `pendingPrekeyDelete` only with role responder.
- `dhs.pk == x25519.getPublicKey(dhs.sk)`.
- An initiator has `cks`. A persisted responder has `dhr`, `cks` and `ckr`. `ckr` implies `dhr`.
- `skipped` groups are strictly increasing by `dh` raw bytes (so each `dh` appears once). Each group is non-empty, with `n` strictly increasing inside it. The total is at most `MAX_SKIPPED_KEYS`.
- Counters are within §3.5. `prevRemoteDh` has at most 64 entries.

`serializeState` checks the same invariants and throws `E2EE_INVALID_STATE` on a failure. This is what stops a responder candidate from being persisted (§6.4).

**Input states.** `encrypt`, `decrypt`, `inspectSession` and `safetyNumber` validate the state they receive with §3.8 and every invariant above. There is one exception: `decrypt` accepts a responder that lacks `dhr`, `cks` and `ckr` (all three absent), which is a candidate from `acceptSession`. Every other invariant still applies. `parseState` and `serializeState` allow no exception. The §15 cost budget counts only the protocol operations of §6 and §7, and excludes input validation and `serializeState`.

### 9.3 Re-stamping and pruning

1. Any stamp later than `now + FUTURE_STAMP_TOLERANCE_MS` (24 h) is set to `now`. That covers `storedAt`, `createdAt` and `pending.createdAt`.
2. Drop skipped keys with `now − storedAt > SKIPPED_KEY_TTL_MS`. Then, if more than `MAX_SKIPPED_KEYS` remain, drop the oldest by `storedAt` (ties broken by `(dh, n)`).

A clock jumping forward by more than the TTL drops skipped keys on the first commit during the jump.

### 9.4 `inspectSession(state)`

Returns `{ suite, role, conversationId, selfDeviceId, peerDeviceId, pending, pendingPrekeyDelete, createdAt }`. `pending` is `{ createdAt }` when the state is pending, and `null` otherwise; `pendingPrekeyDelete` is the id, or `null`. Every stamp returned is `min(stamp, now)`. No key material is returned.

## 10. KeyStore and `withSession`

```ts
interface KeyStore {
  getSession(
    conversationId,
  ): Promise<{ serialized: string; version: number } | null>;
  putSession(
    conversationId,
    serialized: string,
    expectedVersion: number | null,
    opts?: { deletePrekeyIds?: number[] },
  ): Promise<number>;
  deleteSession(conversationId, expectedVersion: number): Promise<void>;
  getPrekey(prekeyId): Promise<Prekey | undefined>;
  deletePrekey(prekeyId): Promise<void>; // idempotent
  withLock<T>(conversationId, fn: () => Promise<T>): Promise<T>;
}
```

`withSession(e2ee, store, conversationId, fn)` validates `conversationId`, then that `fn` is a function, then that `store` has every `KeyStore` method, each else `E2EE_INVALID_INPUT`, before taking the lock. It then runs inside `withLock`:

1. Load the session; `version = loaded?.version ?? null`; parse it if present.
2. **Flush from an earlier crash:** if the state has `pendingPrekeyDelete`, call `deletePrekey`, then continue with an in-memory copy without it, and note that a flush happened.
3. `out = await fn(state)`. `out` is `{ state: SessionStateV3 | null, result }`.
4. If `out.state` is non-null, or a flush happened:
   - `S = out.state`, or the flushed state when `out.state` is null;
   - `putSession(serializeState(S), version, { deletePrekeyIds })`;
   - then `deletePrekey` for each id;
   - the next call's step 2 clears the field.
5. Return `out.result`.

`putSession` semantics:

- A version mismatch throws. It returns the new version on success.
- Stores with transactions apply the session and the prekey deletion atomically.
- Stores without transactions write the session first. A crash between the write and `deletePrekey` leaves `pendingPrekeyDelete` in the stored state, and the next call's step 2 deletes the prekey again (idempotently).

Rules:

- **Persist before sending.** A message from `encrypt` is sent only after the state `encrypt` returned has been persisted through step 4.
- **Caller errors.** Errors thrown by `fn` or the store propagate unchanged. This is the only exemption from "every failure is an `E2eeError`" (§14), because the thrower is caller code.
- **`fn` result.** An `fn` result that is not a plain object (§3.9) → `E2EE_INVALID_INPUT`. An `out.state` whose `conversationId` differs from the call's → `E2EE_INVALID_INPUT`. There is no `peerDeviceId` parameter: the peer is fixed by the conversation's one session, so an `out.state` whose `peerDeviceId` differs from the loaded state's → `E2EE_INVALID_INPUT` (with no loaded state, any peer is accepted). A candidate `out.state` fails `serializeState` (`E2EE_INVALID_STATE`) and nothing is written.

**Ending a conversation** is the consumer's job. It runs inside `withLock`:

1. `deleteSession`;
2. `deletePrekey` for the conversation's prekey, if it still exists;
3. deletion of every invite copy it kept.

Consumers SHOULD do this when the conversation's timer ends, and not only at the next launch (§16).

## 11. Safety numbers v2

The fingerprint key is a 32-byte identity digest taken from the state:

```
idDigest(initiator) = SHA-256("e2ee/s3/fp-id" ‖ 0x01 ‖ lp(UTF-8(deviceId)) ‖ boxPk ‖ SHA-256(JCS(founding)))
idDigest(responder) = SHA-256("e2ee/s3/fp-id" ‖ 0x02 ‖ lp(UTF-8(deviceId)) ‖ boxPk ‖ responderPrekeyDigest)
```

The digits follow the libsignal displayable fingerprint, with the identity digest as the key and the role's `deviceId` as `stableId`:

```
chain(key, stableId):  h = SHA-512(u16be(0) ‖ key ‖ UTF-8(stableId) ‖ key)
                       repeat 5199 times: h = SHA-512(h ‖ key)          (5200 hashes in total)
Fp32(key, id) = chain(key, id)[0..32]
digits30(fp)  = for each i in {0, 1, 2, 3, 4, 5}: c = Σ_{k=0..4} fp[5i+k] · 256^(4−k);
                write (c mod 100000) as 5 decimal digits, zero-padded; concatenate the six groups (30 digits)
```

- **`safetyNumber(state)`** computes both digests from the state, the initiator's from `founding` and the responder's from `responderPrekeyDigest`, placed by `role`. Local is `Fp32(idDigest, selfDeviceId)` for the state's own role, and remote is `Fp32(idDigest, peerDeviceId)` for the other. It returns `{ digits, groups, qrPayload }`:
  - **digits:** `local30 = digits30(local)` and `remote30 = digits30(remote)`. `digits = min(local30, remote30) ‖ max(local30, remote30)`, comparing the strings. `groups` is 12 × 5 digits;
  - **`qrPayload`** = `u16be(SAFETY_NUMBER_VERSION) ‖ local ‖ remote`, 66 bytes. It is directional, not sorted.
- **`verifySafetyNumberPayload(local, scanned)`** returns false if `scanned.length ≠ 66` or `local.qrPayload.length ≠ 66`, if either payload's `u16be` version is not `SAFETY_NUMBER_VERSION` (2), or if `scanned` equals `local.qrPayload`. Otherwise it returns true iff `scanned[2..34] == local.qrPayload[34..66]` and `scanned[34..66] == local.qrPayload[2..34]`, compared in constant time. In words: the peer's local fingerprint is our remote one, and vice versa.
- The responder digest covers the prekey and `SHA-256(kemEk)`, so comparing numbers also detects a substituted ML-KEM key.
- The initiator digest covers the founding handshake, so the number is the same on both sides only if both hold the same founding. Someone who has the invite and can compute the initiator's X25519 `boxSk` from `boxPk` (a quantum attacker) can found as the initiator with their own `ek`, `m` and `dhs`, and the server can drop the real founding message. Without the founding in the digest, both screens would show the same digits (crypto review 2026-12-04). With it, the two digests cover every input to `SK` except `psk`, which `pskTag` checks: the identities and device ids, `ek` and `kemCt` through the founding, and `SPK_B`, `prekeyId` and `kemEk` through `responderPrekeyDigest`. Equal numbers therefore confirm the same `SK` without putting a secret-derived value on screen.
- **Internal core:** `chain` is exported from `brnr-e2ee/testing` (as `fingerprintChain`) for vectors only. Vector `fingerprint.json` feeds it libsignal's published 33-byte serialized inputs (with the `0x05` type byte), and it must reproduce `300354477692869396892869876765458257569162576843440918079131` along with libsignal's 32-byte scannable values.
- **Provenance:** the chain is written from the libsignal description (`rust/protocol/src/fingerprint.rs`, AGPL-3.0). No code is copied, and the vector values carry their source in the vector file.

## 12. Report disclosure

```ts
ReportDisclosure { v: 3; items: Array<{ envelopeId; message: MessageV3; messageKey: B64u; plaintext: string }> }
```

- **`buildReportDisclosure(items)`** takes at least one item `{ envelopeId, message, messageKey, plaintext }`, else `E2EE_INVALID_INPUT`. For each:
  - `envelopeId` is an identifier (§3.4) and `message` is parsed with `parseMessage`;
  - `messageKey` is the 32-byte `mk'` returned by `decrypt`;
  - `plaintext` is the unpadded plaintext as bytes, stored as a string after a strict UTF-8 decode (invalid UTF-8 → `E2EE_INVALID_INPUT`).
- **`verifyReportDisclosureItem(item)`:** parse `item.message`, rebuild `aad` (§7.3), open with `messageKey` and the message's 12-byte `nonce`, unpad, then compare with `UTF-8(item.plaintext)` in constant time. It returns false on any failure and never throws (§3.9). `aad` comes from the message alone, and `messageKey` is the finished `mk'`, so a verifier needs neither party's state.
- **Server side:** the server requires `payload === canonicalJson(parseMessage(payload))` when an envelope is posted, and keeps `SHA-256(UTF-8(payload))`. For a report it checks that digest against `SHA-256(UTF-8(canonicalJson(item.message)))`.
- A disclosure reveals that message's key and plaintext only. It is not franking: it does not prove authorship by cryptography (§18).

## 13. Randomness

`Rng = (n, purpose?) => Uint8Array`. When `opts.rng` is absent, the default is `globalThis.crypto.getRandomValues`. If neither exists → `E2EE_RNG_UNAVAILABLE`, raised by `createE2ee`.

- **Every draw** MUST return a `Uint8Array` of length `n`, else `E2EE_RNG_UNAVAILABLE`.
- **Health check:** `createE2ee` draws two `health` samples of 32 bytes. Neither may be all zero, and they must differ. Nothing is kept.
- **Repeated draws:** where one operation draws secrets that must differ (`initiateSession` `ek` and `dhs`; `generatePrekey` `seed` and `psk`, and the two halves of `kemSeed`), equal values → `E2EE_RNG_UNAVAILABLE`. This catches an RNG that is stuck after passing the health check; it cannot catch one that repeats across calls.
- **Test RNGs:** the RNGs exported by `brnr-e2ee/testing` (`drbgRng`, `tapeRng`) are deterministic and carry the brand `Symbol.for("brnr-e2ee/test-rng")`. `createE2ee` refuses a branded `rng` with `E2EE_RNG_UNAVAILABLE` unless `opts.dangerouslyAllowTestRng === true`. The registered symbol makes the brand visible across the ESM and CJS builds. The brand is on the function, so any wrapper (`rng.bind(null)`, a logging shim) drops it: the check catches a test RNG passed by mistake, not one passed on purpose.

| Operation                   | Draws in order                     |
| --------------------------- | ---------------------------------- |
| `createE2ee`                | `health` 32, `health` 32           |
| `generateIdentity`          | `seed` 32                          |
| `generatePrekey`            | `seed` 32, `kem-seed` 64, `psk` 32 |
| `initiateSession`           | `ek` 32, `encaps` 32, `dhs` 32     |
| `encrypt`                   | `nonce` 12                         |
| `decrypt` with a DH ratchet | `dhs` 32                           |

**Vector tape.** Vector files carry each party's DRBG `seed` and its tape of `{ purpose, bytes }` draws; the generator passes `dangerouslyAllowTestRng: true`. The tape comes from HMAC-DRBG (SHA-256, SP 800-90A §10.1.2) with entropy = the `seed` (hex, 32 bytes), nonce = empty, personalisation `"e2ee/v3/test"`, one `Generate` per draw, and no reseed. Test RNGs assert the purposes.

## 14. Errors

Every failure inside the library throws an `E2eeError` with one of the codes below; the only exception is caller code that throws (§3.9, §10). Each check maps to exactly one code. `test/errors.exhaustive.test.ts` drives every row.

| Code                       | Raised when                                                                                                                                                                                                                                                                  |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `E2EE_UNSUPPORTED_VERSION` | Unknown `v` on any wire or state struct, including a struct of an earlier version                                                                                                                                                                                            |
| `E2EE_UNSUPPORTED_SUITE`   | A message's or bundle's `suite` other than the v3 suite                                                                                                                                                                                                                      |
| `E2EE_INVALID_INPUT`       | Wire struct fails a §3 rule; reflection; a handshake sent to an initiator; bad parameters (§3.9); a report with invalid UTF-8; over `MAX_WIRE_BYTES`; received counters out of range; `createInvite` with a mismatched prekey; a bad `withSession` call or `fn` result (§10) |
| `E2EE_INVALID_STATE`       | State or key pair fails §3 or §9.2; `serializeState` on a candidate; `encrypt` without a sending chain; `Ns` at 2^31−1; a prekey from `lookupPrekey` whose id or public key doesn't match                                                                                    |
| `E2EE_INVALID_KEY`         | An all-zero X25519 result; a `kemEk` that fails the FIPS 203 check                                                                                                                                                                                                           |
| `E2EE_IDENTITY_MISMATCH`   | `initiateSession` with a bundle that fails the commitment                                                                                                                                                                                                                    |
| `E2EE_PREKEY_UNKNOWN`      | `lookupPrekey` returns nothing, or a prekey of another conversation                                                                                                                                                                                                          |
| `E2EE_HANDSHAKE_REQUIRED`  | `acceptSession` on a message without a handshake                                                                                                                                                                                                                             |
| `E2EE_SESSION_EXISTS`      | A responder state receives a different founding handshake                                                                                                                                                                                                                    |
| `E2EE_SKIP_TOO_LARGE`      | A skip over `MAX_SKIP` within the current receiving chain (§7.7 step 4.5)                                                                                                                                                                                                    |
| `E2EE_DUPLICATE_MESSAGE`   | A replay inside the window (§7.7 steps 4.2 and 4.3)                                                                                                                                                                                                                          |
| `E2EE_DECRYPT_FAILED`      | AEAD failure, which includes every handshake forgery; a wrong `pskTag` (§6.4 step 5); §7.7 step 4.0                                                                                                                                                                          |
| `E2EE_INVALID_PADDING`     | AEAD succeeded but unpad failed                                                                                                                                                                                                                                              |
| `E2EE_PLAINTEXT_TOO_LARGE` | Plaintext over 8,192 bytes                                                                                                                                                                                                                                                   |
| `E2EE_AD_MISMATCH`         | `ad` or `expectedAd` doesn't match the message or the state                                                                                                                                                                                                                  |
| `E2EE_RNG_UNAVAILABLE`     | No RNG at `createE2ee`; an `rng` that is not a function or throws; a failed health check; a test RNG without `dangerouslyAllowTestRng`; repeated draws (§13); a draw that is not a `Uint8Array` of the requested length                                                      |

These codes no longer exist and are never raised: `E2EE_BUNDLE_SIGNATURE_INVALID`, `E2EE_DEVICE_LIST_INVALID`, `E2EE_SPK_UNKNOWN`, `E2EE_OTP_UNKNOWN` and `E2EE_SESSION_CONFLICT`.

`details` never contains key material. Callers MUST NOT send codes or their timing to the server: several codes reveal local state.

`isE2eeError(x)` is true for an `E2eeError` of this build, and for any object whose `name` is `"E2eeError"` and whose `code` is in `E2EE_ERROR_CODES`, the exported list of the table's codes in table order, so errors from the other build of the package (ESM and CJS are separate classes) are recognised. It never throws.

## 15. Limits

The library exports these values as the frozen object `LIMITS`. It also exports `SUITE`, the suite id `x25519-mlkem1024-chacha20poly1305-sha256-v3`, and `SUITES`, the list `[SUITE]`.

| Limit                       | Value                                                                                                                                                                                                |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MAX_PLAINTEXT_BYTES`       | 8,192                                                                                                                                                                                                |
| `PADDING_BUCKETS`           | 64, 128, 256, 512, 1,024, 2,048, 4,096, 8,196 (§7.5)                                                                                                                                                 |
| `MAX_WIRE_BYTES`            | **16,384**. Worst case with ML-KEM-1024: 13,926 bytes (`wire-size-v3.json`: 128-byte ids, the founding handshake attached, maximum counters, an 8,192-byte plaintext), leaving 2,458 bytes of margin |
| `MAX_SKIP`                  | 1,000                                                                                                                                                                                                |
| `MAX_SKIPPED_KEYS`          | 2,000, in total per state                                                                                                                                                                            |
| `SKIPPED_KEY_TTL_MS`        | 30 days                                                                                                                                                                                              |
| `MAX_PREV_REMOTE_DH`        | 64                                                                                                                                                                                                   |
| `FINGERPRINT_ITERATIONS`    | 5,200                                                                                                                                                                                                |
| `SAFETY_NUMBER_DIGITS`      | 60                                                                                                                                                                                                   |
| `SAFETY_NUMBER_VERSION`     | **2**                                                                                                                                                                                                |
| `MAX_ID_BYTES`              | 128                                                                                                                                                                                                  |
| `MAX_INT`                   | 2^31−1                                                                                                                                                                                               |
| `FUTURE_STAMP_TOLERANCE_MS` | 24 h                                                                                                                                                                                                 |

Because the worst-case valid message fits, the `MAX_WIRE_BYTES` check in `parseMessage` (§3.8) is unreachable for valid messages; it bounds hostile input.

**Counted-operation budget,** checked by the counted-operation benchmark:

- The worst case is one `acceptSession`, summed with one decrypt, on an established session, of a message that needs 1,000 skips, a DH ratchet and 1,000 more skips. (A candidate has no receiving chain, so the skips cannot follow the accept directly.)
- Its budget is 2,000 + 4 `KDF_CK`, 5 HKDF (one for `tagKey`), 1 HMAC for `pskTag`, 7 X25519 (including the `acceptSession` prekey public-key cross-check of §6.4 step 4), **1 ML-KEM keygen, 1 decapsulation** and 1 AEAD open.
- The bench counts ML-KEM operations under `ops.kemKeygen`, `ops.kemEncaps` and `ops.kemDecaps`.

## 16. Consumer responsibilities

Consumers MUST:

1. **Provide a secure RNG** where `globalThis.crypto` is absent (React Native/Hermes), and install a `globalThis.crypto.getRandomValues` polyfill before the library is first loaded: `@noble/curves` probes it once at load to blind secret scalar multiplications, and without it falls back to an unblinded constant-time path (§18).
2. **Persist every state before sending.** Route every encrypt and decrypt through `withSession`.
3. **Deliver the invite outside the server.**
   - Deliver the invite (`commitment`, `psk`) only through a channel the server can't read, such as the URL fragment.
   - Never send it to the server, log it or put it in analytics.
   - Store the joiner's copy until its session is founded, then delete it.
4. **Generate the prekey and invite before showing the link.**
   - Publish the bundle for the whole life of the conversation.
   - Never rotate the prekey or reuse a `prekeyId`.
5. **Never let the responder found a session.** The library enforces this in `decrypt` (§7.7 step 3). The app must also never call `initiateSession` from the creator's side.
6. **End the conversation only on the local events of §8,** never on an error from an incoming message, and never try to re-found it.
7. **Delete the session, the prekey and the stored invite** when the conversation ends, on its timer. Then run a sweep at launch for anything missed.
8. **Never send error codes or their timing to the server.**
9. **Enforce a server cap of at least `MAX_WIRE_BYTES`** on posted messages, and require canonical payloads where reports are supported.
10. **Never restore session state from backups.** Keep the KeyStore out of OS and cloud backup and sync: on iOS a `…ThisDeviceOnly` keychain accessibility class, on Android `allowBackup=false` or the store's files excluded from backup rules, on web no export of IndexedDB. §18 lists what a restored state costs.

## 17. Versioning

- Wire and state structs are `v: 3`.
- Any change to a label, KDF input, primitive or wire limit is a new suite and a new major version.
- Changes that only bound local state are minor.

## 18. Security notes and accepted risks

THREATMODEL.md expands on each point.

**What 2.0 adds:**

- **Confidentiality against "harvest now, decrypt later".** Every root key descends from `SK`, which depends on the ML-KEM secret.
- **Authentication against an adversary who knows every X25519 private key.** This covers a future quantum attacker.
  - The responder is authenticated by `c`, which is SHA-256 delivered outside the server.
  - The initiator is authenticated by `psk`.
  - Both hold only against parties without the invite. Against a holder of the invite, the initiator is authenticated only by its X25519 identity classically, and by comparing safety numbers against a quantum attacker (§11).
- **The prekey is deleted once the session is durable.** A device stolen afterwards can't decrypt a recorded handshake.

**What 2.0 does not give:**

- **Post-compromise security against a quantum adversary.** A state stolen mid-conversation stays readable, by an attacker with a future quantum computer, until the conversation ends. There is no PQ ratchet.
- **Protection from the web app's server.** On web, whoever serves the JavaScript can read the fragment, and so the invite. The quantum-resistant authentication holds against the network and the message server, not against the web app's host.
- **Anything against a holder of the invite.** The invite is a bearer secret, and anyone holding it can be the initiator. Safety numbers are the check against a stolen invite, including by a quantum attacker, because they cover the founding handshake (§11).

**Accepted by the owner on 2026-12-03:**

- **No independent audit.** That covers this protocol and `@noble/post-quantum`, which has never been independently audited either.
- **No measurement on a low-end device.** ML-KEM-1024 in pure JS under Hermes is estimated at 75-180 ms per operation on a Cortex-A53-class phone: the 768 estimate of 50-120 ms scaled by the 1.5× measured between the two under `--jitless` V8 (`docs/research/pq-bench.mjs`). The upper end exceeds the plan's 150 ms decision rule; Hermes was never measured, so this is a guess either way. Per conversation the responder runs two keygens (`buildBundle`, `acceptSession`) and one decapsulation, and the initiator one encapsulation.
- **No constant-time claim for ML-KEM in JS.** The noble README says so. Local timing attackers are out of scope. For X25519, `@noble/curves` blinds secret scalar multiplications only if WebCrypto was present when it loaded (§16 item 1).
- **No zeroisation:** keys pass through JS strings, which cannot be wiped.

**Also accepted:**

- **Metadata is visible to the server:** who talks to whom, when, and message sizes (bucketed, §7.5). There is no header encryption or sealed sender (§2).
- **Report disclosure is not franking.** A disclosure reveals one message's key and plaintext; it does not prove authorship (§12).
- **State rollback** costs more than lost messages. A restored receiver accepts already-delivered messages again, so the server can replay them. A restored sender reuses message keys at the same `(dh, n)` for new plaintexts (the random nonce keeps every `(key, nonce)` pair distinct, but a report disclosure of one message's `mk'` also opens its twin). A restored state brings back chain and skipped keys that had been deleted, which undoes forward secrecy for whoever holds the backup. `withSession`'s version check does not catch a full restore. Hence §16 item 10.
- **Error codes reveal local state,** for example `E2EE_DUPLICATE_MESSAGE` and `E2EE_PREKEY_UNKNOWN`. Hence §16 item 8.
- **The release pipeline is trusted:** releases are built by CI through npm trusted publishing with provenance, and builds are not reproduced on a second machine.
- **The RNG is trusted.** The health check, the test-RNG brand and the repeated-draw checks (§13) catch some failures, but no check can tell a weak or predictable RNG from a good one.

## 19. Test vectors

Vector files are in `vectors/`, and `test/vectors.test.ts` regenerates every one in memory and compares it byte for byte.

**Required vectors:**

- `bundle-v3.json`, `invite-v3.json`, `x3dh-v3.json`;
- `ratchet-linear`, `ratchet-skip` and `ratchet-interleaved` (v3);
- `aead-ad-v3.json`, `padding.json`, `wire-size-v3.json`;
- `fingerprint.json` (the chain only; the libsignal values apply to `chain`), `safety-number-v2.json`;
- `report-v3.json`, `state-schema-v3.json`, `handshake-resend-v3.json`, `jcs.json`.

**Negative vectors** (`negative-v3.json`):

- a wrong `psk`: it fails at `pskTag`, before any ML-KEM operation, and the counted-operation test asserts zero KEM operations;
- a bundle that fails the commitment;
- a `kemCt` with one bit flipped, which must give `E2EE_DECRYPT_FAILED` with no other signal;
- a `kemEk` with an unreduced coefficient (`E2EE_INVALID_KEY`);
- a handshake sent to an initiator;
- a second founding handshake to a responder;
- a prekey of another conversation (§5.1, §6.4 step 4).

**ML-KEM conformance in CI:** NIST ACVP `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` for ML-KEM-1024 (including the encapsulation- and decapsulation-key checks), the Wycheproof `mlkem_1024_*` files, and the C2SP CCTV ML-KEM-1024 `modulus` and `strcmp` files. CCTV's `unluckysample` vectors are excluded: they target FIPS 203 ipd key generation, and their keys do not match FIPS 203 final. The test also checks noble against `node:crypto` on the same seeds. All run against the pinned `@noble/post-quantum`.

**Reference implementation:** `scripts/ref/` implements v3 from this document alone and must reproduce every vector. For ML-KEM it uses `node:crypto` (OpenSSL 3.5; CI runs Node 24.19), which gives an independent check of keygen and decapsulation.

**Open:** `node:crypto` takes no caller-supplied encapsulation randomness, so it cannot reproduce `kemCt` from the tape.

- The reference implementation therefore checks the initiator's encapsulation by decapsulating the vector's `kemCt` and comparing `SS`.
- **Resolved 2026-12-03:** Node 24.19 `node:crypto` imports a seed-only PKCS#8 ML-KEM-1024 key (OID 2.16.840.1.101.3.4.4.3, private key choice `[0]` with the 64-byte `d ‖ z`), and gives the same `kemEk` as noble on the same seed. The reference implementation therefore does keygen from `kemSeed` independently of noble. Node 22 (OpenSSL 3.0) has no ML-KEM; the differential test skips there, and `verify` runs on Node 24.
