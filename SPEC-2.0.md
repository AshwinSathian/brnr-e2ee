# brnr-e2ee 2.0 protocol specification (draft)

Status: draft for brnr-e2ee 2.0.0, 2026-12-03. Not implemented. It replaces SPEC.md (1.x) when 2.0 ships: the implementing work merges this file into SPEC.md and deletes this one. The plan and the reasoning behind every decision are in `docs/research/post-quantum.md` ("Final plan").

**This protocol has had no independent security audit and no formal verification.** The owner decided on 2026-12-03 to ship 2.0 without the device measurement and the external audit (see §18).

Suite: `x25519-mlkem1024-chacha20poly1305-sha256-v3`. Every struct is `v: 3`. Nothing from 1.x interoperates with 2.0: no 1.x message, bundle, key or state is accepted, and none is migrated.

---

## 0. What changed from 1.x, in one list

Added:

- ML-KEM-1024 in the handshake (hybrid PQXDH, §6). Why 1024 and not 768: §3.1.
- **Invites** (§5): the responder's bundle is bound to the invite by a commitment `c`, and a pre-shared secret `psk` from the invite enters the handshake.
- ChaCha20-Poly1305 (IETF), with a 12-byte random nonce (§7.4).
- Safety numbers v2, computed from the session state (§11).

Removed, with the reasons in the plan:

- Suites v1 and v2.
- Ed25519, and with it account keys, signed device keys, `deviceBoxPkSig` and `spkSig`, the bundle signature check, and every pin of a signing key. Authentication now rests on the invite: the commitment `c` covers the responder, and `psk` covers the initiator.
- One-time prekeys, and the device-level replay set (§8.6 of 1.x).
- Signed device lists (§5.5), the device-link ceremony (§13) and the account identity.
- Several sessions per conversation: retirement, eviction, routing by `sid`, the conflict flow, and recovery and refresh (`RecoveryTrackerV1`). A conversation holds **one session for its whole life**; if the session is lost, the conversation is over (§8).
- `sid`, `handshakeDigest`, `acceptedHandshakes`, `pendingReplayRecords`, `lastUsedAt` and the idle TTL.

Unchanged except for labels: the Double Ratchet KDF chain (§7), padding, the strict encodings (§3), JCS, the RNG rules, the report disclosure format apart from the nonce length, and the error discipline.

## 1. Conventions

As SPEC 1.x §1. In addition: `kemEk` is an ML-KEM-1024 encapsulation key (1,568 bytes), `kemCt` an ML-KEM-1024 ciphertext (1,568 bytes), and `kemSeed` the 64-byte FIPS 203 key-generation seed `d ‖ z`.

## 2. Roles and scope

A **conversation** is between exactly two devices: the **responder** (in BRNR, the chat creator) and the **initiator** (in BRNR, the joiner).

- The responder makes an invite: a prekey, a bundle, a commitment `c` and a secret `psk`. It publishes the bundle and hands `c` and `psk` to the initiator outside the server, in BRNR through the invite link's fragment.
- The initiator verifies the bundle against `c`, then founds the session. It is the only side that ever founds one.
- The responder accepts exactly one founding handshake per conversation, and then deletes the prekey.

The library holds no storage and makes no network calls. Header encryption, sealed sender, multi-device, groups, key backup and key transparency remain out of scope.

## 3. Primitives and encodings

| Role      | Primitive                                                | Implementation                                                              |
| --------- | -------------------------------------------------------- | --------------------------------------------------------------------------- |
| DH        | X25519 (RFC 7748)                                        | `@noble/curves/ed25519.js` `x25519`                                         |
| KEM       | ML-KEM-1024 (FIPS 203)                                   | `@noble/post-quantum/ml-kem.js` `ml_kem1024`, version 0.7.1, pinned exactly |
| AEAD      | ChaCha20-Poly1305 (RFC 8439), 12-byte nonce, 16-byte tag | `@noble/ciphers/chacha.js` `chacha20poly1305`                               |
| Hash      | SHA-256; SHA-512 for safety numbers only                 | `@noble/hashes/sha2.js`                                                     |
| MAC / KDF | HMAC-SHA256, HKDF-SHA256                                 | `@noble/hashes/hmac.js`, `@noble/hashes/hkdf.js`                            |

`src/primitives.ts` stays the only module that imports `@noble/*`.

- **ML-KEM `KeyGen(kemSeed)`** is FIPS 203 `ML-KEM.KeyGen_internal(d, z)`, with `d = kemSeed[0..32]` and `z = kemSeed[32..64]`. It returns `(kemEk, dk)`. `dk` exists only in memory, and is never serialised.
- **`Encaps(kemEk, m)`** is FIPS 203 `ML-KEM.Encaps_internal(kemEk, m)`, with `m` a 32-byte RNG draw. Before it runs, `kemEk` MUST pass the FIPS 203 §7.2 encapsulation-key check (length and modulus), else `E2EE_INVALID_KEY`.
- **`Decaps(dk, kemCt)`** is FIPS 203 `ML-KEM.Decaps_internal`. It never fails. A wrong ciphertext yields the implicit-rejection key, so the handshake derives a different `SK` and the first message fails with `E2EE_DECRYPT_FAILED`. Implementations MUST NOT detect or report a "KEM failure" any other way.
- **Copies.** Every byte array handed to a primitive is a fresh copy, so a caller cannot mutate it while the primitive runs (noble-post-quantum issue #58).
- **One parameter set.** `kemEk` and `kemCt` of any other length are rejected by the §4.1 length rule before any ML-KEM work, so an ML-KEM-768 or -512 key or ciphertext can never be substituted. There is no negotiation.

### 3.1 Why ML-KEM-1024

The suite first named ML-KEM-768 (NIST category 3). The owner moved it to ML-KEM-1024 (category 5) on 2026-12-03, before any release, for margin:

- On 2026-11-30 Anthropic published four papers on quantum attacks against structured (module) lattices, the problem family under ML-KEM and ML-DSA. The papers, the Cryptography Incident Review Group and Trail of Bits all say the attacks are not practical at ML-KEM parameter sizes, and no faster classical attack was reported. The results lower long-term confidence in structured lattices; they do not break ML-KEM-768.
- 2.0 has no PQ ratchet and no algorithm agility inside a suite (§17), so a later move costs a new major version and a new suite for every conversation. Taking the larger set now is cheaper than that.
- Signal's PQXDH and CNSA 2.0 also use ML-KEM-1024.
- **Cost:** +384 bytes for `kemEk` and +480 bytes for `kemCt`, raw. That is about +512 base64url characters per bundle and +640 per founding message, which still fits `MAX_WIRE_BYTES` (§15). Each ML-KEM operation is about 1.5× slower: 15-19 ms against 10-13 ms per operation under `--jitless` V8 on an Apple M4 Pro, 0.2-0.3 ms for both with the JIT (§18). The prekey is unchanged: it stores the 64-byte seed.
- **What it does not change:** the hybrid. If ML-KEM fails outright, `SK` still rests on the three X25519 terms (§6.2), as in 1.x, and authentication never rested on ML-KEM (§5.3, §6.1).

Encodings, input rules, timestamps, JCS, strict objects, parameter order, callbacks, the clock and plain objects follow SPEC 1.x §4.1-§4.8, with these changes:

- **Fixed lengths (§4.1):** X25519 keys 32, `kemEk` 1,568, `kemCt` 1,568, `kemSeed` 64, `psk` 32, commitment 32, nonce 12, digests 32. Signatures and `sid` no longer exist.
- **Keys (§4.2):** the X25519 rules are unchanged. `kemEk` is checked as above wherever it is decoded (bundle, state), and a failure → `E2EE_INVALID_KEY`. The Ed25519 rules are deleted.
- **Identifiers (§4.3):** `conversationId`, `deviceId`, `senderDeviceId`, `recipientDeviceId` and `envelopeId`. `accountId` and `requestId` are deleted.
- **Integers (§4.4):** `prekeyId` is in `[1, 2^31−1]`. `spkId`, `otpId` and `epoch` are deleted.
- **Strict objects (§4.7):**
  - Rule 1 uses `v: 3`.
  - Rule 2 applies to the nested `handshake` only, because the AD no longer has a `v`.
  - Rule 3 applies to the message's `suite` and the bundle's `suite`.
  - A stored state with another `suite` is `E2EE_INVALID_STATE` (§9.1): state never comes from the wire, so it is corrupt, not from a newer peer.
  - The device-list rules are deleted.
  - There is one shape per struct, so the "suite shapes" paragraph is deleted.
  - Nested structs: `header`, `ad`, `handshake` and `founding`.
- **String input (§4.7):** `parseMessage` and `parseBundle` refuse text longer than `MAX_WIRE_BYTES` UTF-16 code units with `E2EE_INVALID_INPUT` before `JSON.parse`. Object input keeps the checks it had: `parseMessage` measures `len(JCS)` after the parse, and a bundle has no size limit beyond its fixed field lengths. A string's UTF-16 length never exceeds its UTF-8 byte length, so no text within the limit is refused.
- **Parameters (§4.8):** key-pair structs are `self` and `prekey`. Boolean verifiers are `verifyBundle`, `verifySafetyNumberPayload` and `verifyReportDisclosureItem`. None throws on any argument: a hostile argument (a throwing getter or Proxy) is malformed and gives `false`. `verifyBundle` and `verifyReportDisclosureItem` let an error that is not an `E2eeError` propagate, because only a library bug raises one; `verifySafetyNumberPayload` calls nothing but byte comparisons, so any throw there comes from reading an argument and gives `false`.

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

- `generateIdentity(deviceId)`: one `seed` draw of 32 bytes. `boxSk = seed`, `boxPk = x25519.getPublicKey(seed)`.
- `generatePrekey({ conversationId, prekeyId })` validates `conversationId` (an identifier, §4.3), then `prekeyId`, else `E2EE_INVALID_INPUT` with no draws. It copies `conversationId` into the record and draws, in order:
  1. `seed` 32 for the X25519 half: `sk = seed`, `pk = x25519.getPublicKey(seed)`;
  2. `kem-seed` 64: `kemSeed`;
  3. `psk` 32.

  If `seed` equals `psk`, or the two halves of `kemSeed` are equal → `E2EE_RNG_UNAVAILABLE` (§13).

  `createdAt = now()`.

- A `Prekey` holds no `kemEk`. The library recomputes it with `KeyGen(kemSeed)` whenever it needs it. This keeps a stored prekey at most 469 bytes of JSON (a 128-byte `conversationId` and the largest `prekeyId`), below BRNR mobile's 2,048-byte secret-store cap.
- **A prekey belongs to one conversation, and the library enforces it.** `createInvite` and `acceptSession` refuse a prekey whose `conversationId` is not theirs. Without this, the holder of one invite could found any other unfounded conversation of the same device: the commitment is a hash of public data and the attacker knows that invite's `psk`, so the `pskTag` and `SK` checks pass for any `conversationId` (security review 2026-12-04). Consumers also MUST NOT use a prekey for a second conversation, MUST NOT rotate it while its conversation lives, and MUST NOT reuse a `prekeyId` on a device (§16).

### 5.2 Bundle

```ts
Bundle { v: 3; suite; deviceId; boxPk; prekeyId; prekeyPk; kemEk }
```

- `buildBundle({ device, prekey })` copies the fields, and computes `kemEk = KeyGen(prekey.kemSeed).kemEk`. It costs one ML-KEM keygen.
- `parseBundle(raw)` is a strict parse plus the key checks of §3. There is no signature to verify.
- A server can store and serve a bundle, but cannot vouch for it. **Only the commitment authenticates a bundle.**

### 5.3 Invite commitment and `psk`

```
c = SHA-256("e2ee/s3/invite" ‖ lp(UTF-8(conversationId)) ‖ lp(UTF-8(bundle.deviceId)) ‖ bundle.boxPk
            ‖ u32be(bundle.prekeyId) ‖ bundle.prekeyPk ‖ SHA-256(bundle.kemEk) ‖ lp(UTF-8(bundle.suite)))
```

- `createInvite({ conversationId, bundle, prekey })` returns `{ commitment: b64u(c), psk: prekey.psk }`. It checks that `prekey.conversationId == conversationId`, then that `bundle` was built from `prekey` (equal `prekeyId` and `prekeyPk`, then equal `kemEk` with `KeyGen(prekey.kemSeed)`, one ML-KEM keygen), else `E2EE_INVALID_INPUT`. The parameters are validated in order: `conversationId`, then `bundle` (wire), then `prekey` (state). The `kemEk` check stops a consumer from committing to a bundle whose ML-KEM key was swapped, for example in a copy fetched back from the server: the initiator would encapsulate to a key the responder can't decapsulate, and the conversation would fail at its first message.
- `verifyBundle({ conversationId, bundle, commitment })` returns true iff `bundle` parses and its `c` equals `commitment`, compared in constant time. It never throws on any input: every `E2eeError` becomes `false`. An error that is not an `E2eeError` can only come from a bug in the library, and it propagates rather than being reported as a bad bundle.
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

Each DH output is checked as in SPEC 1.x §4.2. What each input binds:

- `psk` means only an invite holder can derive `SK`. This authenticates the initiator to the responder, even against an adversary who knows every X25519 private key.
- `SHA-256(kemEk)` and `SHA-256(kemCt)` bind the KEM public key and ciphertext, so the security does not rest on ML-KEM's binding properties (plan, attack 3).
- `conversationId` and both identities in `info` give the two sides different keys unless they agree on all of them. This covers the unknown-key-share case of SPEC 1.x §6.5.

### 6.3 `initiateSession({ conversationId, self, peerBundle, commitment, psk })`

1. Parse `peerBundle`. Then check `verifyBundle({ conversationId, bundle: peerBundle, commitment })`, else `E2EE_IDENTITY_MISMATCH`. Nothing else in the handshake happens before this check. As for any function (SPEC 1.x §4.8), the plain parameters are validated first in signature order: a `commitment` or `psk` that is not base64url of 32 bytes → `E2EE_INVALID_INPUT`, so `E2EE_IDENTITY_MISMATCH` means a well-formed commitment that does not match.
2. `peerBundle.boxPk ≠ self.boxPk`, else `E2EE_INVALID_INPUT` (reflection).
3. Draw `ek` 32, then `encaps` 32 (`m`), then `dhs` 32. Equal `ek` and `dhs` → `E2EE_RNG_UNAVAILABLE`.
4. Compute `(kemCt, SS)` and `SK` (§6.2).
5. `handshake = { v: 3, initiatorBoxPk: self.boxPk, initiatorEphPk: EK_A.pk, prekeyId, kemCt, pskTag }`, with `pskTag` per §6.1.
6. Return a new state (§9):
   - `role = "initiator"`, `founding = handshake`, `pending = { createdAt: now }`;
   - `responderPrekeyDigest = SHA-256(u32be(prekeyId) ‖ prekeyPk ‖ SHA-256(kemEk))`;
   - ratchet initialised per §7.2.

There is no `existing` parameter. A conversation that already has a state never founds again.

### 6.4 `acceptSession({ conversationId, self, message, lookupPrekey })`

Inside `withSession`, the caller pre-loads `prekey = await store.getPrekey(message.handshake.prekeyId)` and passes a synchronous `lookupPrekey`. The checks run in this order:

1. Strict parse of `message`. `message.handshake` must be present, else `E2EE_HANDSHAKE_REQUIRED`.
2. `ad.conversationId == conversationId` and `ad.recipientDeviceId == self.deviceId`, else `E2EE_AD_MISMATCH`.
3. `initiatorBoxPk ≠ self.boxPk`, else `E2EE_INVALID_INPUT` (reflection).
4. `lookupPrekey(prekeyId)` returns a prekey, else `E2EE_PREKEY_UNKNOWN` (`undefined` and `null` both mean nothing). Its `prekeyId` must equal the requested id, and `pk == x25519.getPublicKey(sk)`, else `E2EE_INVALID_STATE`. Its `conversationId` must equal `conversationId`, else `E2EE_PREKEY_UNKNOWN`: the device has no prekey with that id for this conversation. The `prekeyId` and `pk` checks come first, so a record failing both gives `E2EE_INVALID_STATE`.
5. Recompute `pskTag` with `prekey.psk` and compare in constant time, else `E2EE_DECRYPT_FAILED`. No ML-KEM work happens before this step.
6. `(kemEk, dk) = KeyGen(prekey.kemSeed)`. `SS = Decaps(dk, kemCt)`. Compute `SK` with `psk = prekey.psk` (§6.2).
7. Return a **candidate** state:
   - `role = "responder"`, `founding = message.handshake`, `peerDeviceId = ad.senderDeviceId`, `pendingPrekeyDelete = prekeyId`;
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

### 7.2 Initialisation

Initialisation is SPEC 1.x §7.2 with `SK` from §6.2.

- **Initiator:** `DHs = keypair(dhs)`, `DHr = SPK_B`, `(RK, CKs) = KDF_RK(SK, X25519(DHs.sk, DHr))`.
- **Responder:** `DHs = (SPK_B.pk, SPK_B.sk)`, `RK = SK`.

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

### 7.4 Nonce

`nonce = rng(12, "nonce")`, drawn fresh for every message. `mk'` is unique per message, so the nonce is not what carries security. The random nonce exists so that a state rollback (THREATMODEL) cannot repeat a `(key, nonce)` pair with a different plaintext. **A nonce derived from `mk'` is forbidden.**

### 7.5 Padding

Padding is SPEC 1.x §7.5, unchanged: the buckets, `pad`, unpad, and the wire length check `len(ciphertext) = B + 16`, checked on the string before decoding.

### 7.6 `encrypt({ state, plaintext, ad })`

This is SPEC 1.x §7.6 encrypt, with these changes:

- step 2 checks `ad` against `state.conversationId`, `state.selfDeviceId` and `state.peerDeviceId` (as `recipientDeviceId`);
- the header has no `sid`;
- the nonce is 12 bytes;
- `founding` is attached while `pending` is set (initiator only).

### 7.7 `decrypt({ state, message, expectedAd })`

The input state is never mutated, and every failure leaves it unchanged.

1. Strict parse of `message`, with the length rules and `MAX_WIRE_BYTES`.
2. `JCS(message.ad) == JCS(expectedAd)`, `expectedAd.conversationId == state.conversationId`, `expectedAd.senderDeviceId == state.peerDeviceId` and `expectedAd.recipientDeviceId == state.selfDeviceId`, else `E2EE_AD_MISMATCH`.
3. If `message.handshake` is present:
   - if `state.role` is `"initiator"` → `E2EE_INVALID_INPUT`, because a responder never founds;
   - if `JCS(message.handshake) ≠ JCS(state.founding)` → `E2EE_SESSION_EXISTS`, because the conversation already has its one session. The consumer drops the message and keeps the conversation (§8): anyone can cause this code.
4. Run the Double Ratchet steps of SPEC 1.x §7.6 step 5 (0 to 5) and `skip`, with skipped keys keyed by `(dh, n)`, and one change to step 5.4: when `pn − Nr > MAX_SKIP`, `skip(S, pn)` is not run and no key of the old receiving chain is derived or stored. This also holds when there is no receiving chain yet (a responder's first decrypt), where 1.x raised `E2EE_SKIP_TOO_LARGE` with nothing to derive; `pn ≤ Nr` skips nothing, as in 1.x. Those messages are lost (more than `MAX_SKIP` of them). Failing instead would leave every later chain unreadable as well, because each new chain's `pn` repeats the gap, so a peer that truly lost more than `MAX_SKIP` messages could never be heard again (decision review 2026-12-04). A late copy of an abandoned message is `E2EE_DUPLICATE_MESSAGE` while its `dh` is in `prevRemoteDh`, and `E2EE_DECRYPT_FAILED` after, through a new DH ratchet whose open fails. Step 5.5 is unchanged: `n − Nr > MAX_SKIP` on the current chain is `E2EE_SKIP_TOO_LARGE`.
5. Compute `mk'`, open → `E2EE_DECRYPT_FAILED`, unpad → `E2EE_INVALID_PADDING`.
6. Commit: delete the used skipped key, clear `pending`, and apply §9.3. Return `{ state, plaintext, messageKey: mk' }`.

The replay rule is SPEC 1.x §7.6 restricted to one session. A replay is detected through `Nr`, the skipped keys and `prevRemoteDh` (64). A replayed founding message routes to the existing session and is a duplicate. No replay changes state.

## 8. One session per conversation

- A conversation has at most one state, and a state has exactly one session.
- **Nothing re-founds a session.** Only local events end the conversation:
  - a device loses its state, or its state is unreadable (`E2EE_INVALID_STATE` from `parseState`);
  - the consumer's own rule, for example no successfully decrypted message for a period the consumer chooses.

  The consumer then shows that the conversation can't continue, and offers a new invite.

- **An error from `decrypt` or `acceptSession` drops that one message and nothing else.** `E2EE_SESSION_EXISTS`, `E2EE_SKIP_TOO_LARGE`, `E2EE_DUPLICATE_MESSAGE` and `E2EE_DECRYPT_FAILED` are all raised before or instead of authentication, so anyone who can post a message can cause them: a copy of a genuine message with one handshake character changed gives `E2EE_SESSION_EXISTS`, and a fresh `dh` with `n = 5000` gives `E2EE_SKIP_TOO_LARGE`. If they ended the conversation, one forged message would end it for good, which is worse than dropping messages (crypto review 2026-12-04). The state is unchanged by any failed call, so later genuine messages still decrypt.
- The library gives no recovery signals. A peer that really did skip more than `MAX_SKIP` messages leaves the rest of that chain undecryptable, and the conversation heals at the peer's next ratchet step (§7.7 step 4), which follows the next message the peer receives.
- **Consumer timeout (recommended):** end a conversation when the device has sent at least one message since its last successful decrypt and that decrypt is more than 7 days old. A timer that counts only successful decrypts cannot be reset by forged traffic, and a quiet conversation in which nobody writes never ends by it. A device wall-clock jump can fire it early; that is the consumer's choice to accept, since nothing re-founds.
- **Liveness.** A responder whose prekey is gone (it accepted, then lost the state) fails with `E2EE_PREKEY_UNKNOWN` on any new founding attempt. A hostile server can drop messages, which it always could, but it can no longer force re-initiations (THREATMODEL 1.x item 2 is gone).
- **Consumer rule:** the responder's client sends one control message as soon as it accepts. That ends the initiator's `pending` phase, so later messages stop carrying the 2.3 KB handshake.

## 9. Session state (`v: 3`)

### 9.1 Schema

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

### 9.2 Invariants

`parseState` and `serializeState` enforce these. A failure → `E2EE_INVALID_STATE`.

- `founding.initiatorBoxPk` equals `selfBoxPk` for an initiator, and `peerBoxPk` for a responder. `selfBoxPk ≠ peerBoxPk`.
- `pending` and role initiator, or no `pending`. `pendingPrekeyDelete` only with role responder.
- `dhs.pk == x25519.getPublicKey(dhs.sk)`.
- An initiator has `cks`. A persisted responder has `dhr`, `cks` and `ckr`. `ckr` implies `dhr`.
- `skipped` groups are strictly increasing by `dh` raw bytes. Each group is non-empty, with `n` strictly increasing inside it. The total is at most the cap.
- Counters are within §4.4. `prevRemoteDh` has at most 64 entries.

The candidate exception in `decrypt` is SPEC 1.x §9.2a for one session: a responder without `dhr`, `cks` and `ckr` is accepted by `decrypt` only.

### 9.3 Re-stamping and pruning

Same as SPEC 1.x §9.3 steps 1-2 (re-stamp future stamps; drop skipped keys past `SKIPPED_KEY_TTL_MS`, then the oldest beyond the cap). Step 3, dropping idle sessions, is deleted.

### 9.4 `inspectSession(state)`

Returns `{ suite, role, conversationId, selfDeviceId, peerDeviceId, pending, pendingPrekeyDelete, createdAt }`. No key material.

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

`withSession(e2ee, store, conversationId, fn)` runs inside `withLock`:

1. Load the session, and parse it if present.
2. **Flush from an earlier crash:** if the state has `pendingPrekeyDelete`, call `deletePrekey`, then continue with an in-memory copy without it, and note that a flush happened.
3. `out = await fn(state)`. `out` is `{ state: SessionStateV3 | null, result }`.
4. If `out.state` is non-null, or a flush happened:
   - `putSession(serializeState(S), version, { deletePrekeyIds })`;
   - then `deletePrekey` for each id;
   - the next call's step 2 clears the field.
5. Return `out.result`.

`putSession` semantics:

- A version mismatch throws.
- Stores with transactions apply the session and the prekey deletion atomically.
- Stores without transactions write the session first.

`withSession` keeps the 1.x rules for persisting before sending, for errors thrown by `fn` or the store, and for an `out.state` whose `conversationId` differs from the call's. There is no `peerDeviceId` parameter: the peer is fixed by the conversation's one session, so an `out.state` whose `peerDeviceId` differs from the loaded state's → `E2EE_INVALID_INPUT` (with no loaded state, any peer is accepted). A candidate `out.state` fails `serializeState` (`E2EE_INVALID_STATE`) and nothing is written. Tracker handling is deleted.

**Ending a conversation** is the consumer's job. It runs inside `withLock`:

1. `deleteSession`;
2. `deletePrekey` for the conversation's prekey, if it still exists;
3. deletion of every invite copy it kept.

Consumers SHOULD do this when the conversation's timer ends, and not only at the next launch (§16).

## 11. Safety numbers v2

The libsignal chain, `Fp32` and `digits30`, are SPEC 1.x §12, unchanged. `SAFETY_NUMBER_VERSION` becomes 2. The fingerprint key is no longer an account signing key. It is a 32-byte identity digest taken from the state:

```
idDigest(initiator) = SHA-256("e2ee/s3/fp-id" ‖ 0x01 ‖ lp(UTF-8(deviceId)) ‖ boxPk ‖ SHA-256(JCS(founding)))
idDigest(responder) = SHA-256("e2ee/s3/fp-id" ‖ 0x02 ‖ lp(UTF-8(deviceId)) ‖ boxPk ‖ responderPrekeyDigest)
```

- `safetyNumber(state)` computes both digests from the state. Local is `self*`, and remote is `peer*`, placed by `role`. It uses the device ids as `stableId`, and returns `{ digits, groups, qrPayload }` as in 1.x.
- `verifySafetyNumberPayload(local, scanned)` is unchanged, apart from the version.
- The responder digest covers the prekey and `SHA-256(kemEk)`, so comparing numbers also detects a substituted ML-KEM key.
- The initiator digest covers the founding handshake, so the number is the same on both sides only if both hold the same founding. Someone who has the invite and can compute the initiator's X25519 `boxSk` from `boxPk` (a quantum attacker) can found as the initiator with their own `ek`, `m` and `dhs`, and the server can drop the real founding message. Without the founding in the digest, both screens would show the same digits (crypto review 2026-12-04). With it, the two digests cover every input to `SK` except `psk`, which `pskTag` checks: the identities and device ids, `ek` and `kemCt` through the founding, and `SPK_B`, `prekeyId` and `kemEk` through `responderPrekeyDigest`. Equal numbers therefore confirm the same `SK` without putting a secret-derived value on screen.

## 12. Report disclosure

SPEC 1.x §14, with `MessageV3` and a 12-byte nonce. `ReportDisclosure` becomes `v: 3`.

## 13. Randomness

SPEC 1.x §15 (the rules, the health check, the test-RNG brand), with this draw table:

| Operation                   | Draws in order                     |
| --------------------------- | ---------------------------------- |
| `createE2ee`                | `health` 32, `health` 32           |
| `generateIdentity`          | `seed` 32                          |
| `generatePrekey`            | `seed` 32, `kem-seed` 64, `psk` 32 |
| `initiateSession`           | `ek` 32, `encaps` 32, `dhs` 32     |
| `encrypt`                   | `nonce` 12                         |
| `decrypt` with a DH ratchet | `dhs` 32                           |

The vector RNG tape is unchanged (HMAC-DRBG, personalisation `"e2ee/v3/test"`).

## 14. Errors

The 1.x discipline is unchanged: each check maps to exactly one code, `details` never holds key material, and codes are never sent to the server.

| Code                       | Raised when                                                                                                                                                                                                     |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `E2EE_UNSUPPORTED_VERSION` | Unknown `v` on any struct, including any 1.x struct                                                                                                                                                             |
| `E2EE_UNSUPPORTED_SUITE`   | A message's or bundle's `suite` other than the v3 suite                                                                                                                                                         |
| `E2EE_INVALID_INPUT`       | Wire struct fails §3; reflection; a handshake sent to an initiator; bad parameters; a report with invalid UTF-8; over `MAX_WIRE_BYTES`; received counters out of range; `createInvite` with a mismatched prekey |
| `E2EE_INVALID_STATE`       | State or key pair fails §3 or §9.2; `serializeState` on a candidate; `encrypt` without a sending chain; `Ns` at 2^31−1; a prekey from `lookupPrekey` that doesn't match                                         |
| `E2EE_INVALID_KEY`         | An all-zero X25519 result; a `kemEk` that fails the FIPS 203 check                                                                                                                                              |
| `E2EE_IDENTITY_MISMATCH`   | `initiateSession` with a bundle that fails the commitment                                                                                                                                                       |
| `E2EE_PREKEY_UNKNOWN`      | `lookupPrekey` returns nothing, or a prekey of another conversation                                                                                                                                             |
| `E2EE_HANDSHAKE_REQUIRED`  | `acceptSession` on a message without a handshake                                                                                                                                                                |
| `E2EE_SESSION_EXISTS`      | A responder state receives a different founding handshake                                                                                                                                                       |
| `E2EE_SKIP_TOO_LARGE`      | A skip over `MAX_SKIP` within the current receiving chain (§7.7 step 4)                                                                                                                                         |
| `E2EE_DUPLICATE_MESSAGE`   | A replay inside the window (§7.7)                                                                                                                                                                               |
| `E2EE_DECRYPT_FAILED`      | AEAD failure, which includes every handshake forgery; DR step 5.0                                                                                                                                               |
| `E2EE_INVALID_PADDING`     | AEAD succeeded but unpad failed                                                                                                                                                                                 |
| `E2EE_PLAINTEXT_TOO_LARGE` | Plaintext over 8,192 bytes                                                                                                                                                                                      |
| `E2EE_AD_MISMATCH`         | `ad` or `expectedAd` doesn't match the message or the state                                                                                                                                                     |
| `E2EE_RNG_UNAVAILABLE`     | As in 1.x, plus the `generatePrekey` equality checks                                                                                                                                                            |

Deleted codes: `E2EE_BUNDLE_SIGNATURE_INVALID`, `E2EE_DEVICE_LIST_INVALID`, `E2EE_SPK_UNKNOWN`, `E2EE_OTP_UNKNOWN` and `E2EE_SESSION_CONFLICT`.

## 15. Limits

| Limit                       | Value                                                                                                                                                                                                |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MAX_PLAINTEXT_BYTES`       | 8,192                                                                                                                                                                                                |
| `PADDING_BUCKETS`           | as in 1.x                                                                                                                                                                                            |
| `MAX_WIRE_BYTES`            | **16,384**. Worst case with ML-KEM-1024: 13,926 bytes (`wire-size-v3.json`: 128-byte ids, the founding handshake attached, maximum counters, an 8,192-byte plaintext), leaving 2,458 bytes of margin |
| `MAX_SKIP`                  | 1,000                                                                                                                                                                                                |
| `MAX_SKIPPED_KEYS`          | 2,000                                                                                                                                                                                                |
| `SKIPPED_KEY_TTL_MS`        | 30 days                                                                                                                                                                                              |
| `MAX_PREV_REMOTE_DH`        | 64                                                                                                                                                                                                   |
| `FINGERPRINT_ITERATIONS`    | 5,200                                                                                                                                                                                                |
| `SAFETY_NUMBER_DIGITS`      | 60                                                                                                                                                                                                   |
| `SAFETY_NUMBER_VERSION`     | **2**                                                                                                                                                                                                |
| `MAX_ID_BYTES`              | 128                                                                                                                                                                                                  |
| `MAX_INT`                   | 2^31−1                                                                                                                                                                                               |
| `FUTURE_STAMP_TOLERANCE_MS` | 24 h                                                                                                                                                                                                 |

Deleted: `MAX_SESSIONS`, `MAX_ACCEPTED_HANDSHAKES`, `MAX_RECOVERIES_PER_DAY`, `RECOVERY_*`, `REFRESH_INTERVAL_MS`, `RETIRED_SESSION_TTL_MS`, `MAX_PENDING_RECORDS`, `MAX_DEVICES`, `MAX_SUITES` and `MAX_STABLE_ID_BYTES`.

**Counted-operation budget,** replacing 1.x §17:

- The worst-case accept-and-decrypt is one `acceptSession` plus one decrypt of a message that needs 1,000 skips, a DH ratchet and 1,000 more skips.
- Its budget is 2,000 + 4 `KDF_CK`, 5 HKDF (one for `tagKey`), 1 HMAC for `pskTag`, 7 X25519, **1 ML-KEM keygen, 1 decapsulation** and 1 AEAD open.
- The bench counts ML-KEM operations under `ops.kemKeygen`, `ops.kemEncaps` and `ops.kemDecaps`.

## 16. Consumer responsibilities

Consumers MUST:

1. **Provide a secure RNG** where `globalThis.crypto` is absent, and install the `getRandomValues` polyfill before the library loads (1.x item 1).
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

These replace the relevant parts of THREATMODEL.md for 2.0.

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
- **No constant-time claim for ML-KEM in JS.** The noble README says so, and THREATMODEL 1.x item 16 stands for X25519. Local timing attackers are out of scope.
- **No zeroisation:** keys pass through JS strings (1.x item 8).

**Kept from 1.x:** metadata is visible to the server (item 9); report disclosure is not franking (item 10); state rollback (item 11), which costs more than lost messages: a restored receiver accepts already-delivered messages again, so the server can replay them; a restored sender reuses message keys at the same `(dh, n)` for new plaintexts (the random nonce keeps every `(key, nonce)` pair distinct, but a report disclosure of one message's `mk'` also opens its twin); and a restored state brings back chain and skipped keys that had been deleted, which undoes forward secrecy for whoever holds the backup. `withSession`'s version check does not catch a full restore. Hence §16 item 10; error codes reveal local state (item 12); the release pipeline (item 14); the trusted RNG (item 20).

## 19. Test vectors

Every vector file is regenerated for v3, and the 1.x files are deleted.

**Required vectors:**

- `bundle-v3.json`, `invite-v3.json`, `x3dh-v3.json`;
- `ratchet-linear`, `ratchet-skip` and `ratchet-interleaved` (v3);
- `aead-ad-v3.json`, `padding.json` (unchanged), `wire-size-v3.json`;
- `fingerprint.json` (the chain only; the libsignal values still apply to `chain`), `safety-number-v2.json`;
- `report-v3.json`, `state-schema-v3.json`, `handshake-resend-v3.json`, `jcs.json`.

**Negative vectors:**

- a wrong `psk`: it fails at `pskTag`, before any ML-KEM operation, and the counted-operation test asserts zero KEM operations;
- a bundle that fails the commitment;
- a `kemCt` with one bit flipped, which must give `E2EE_DECRYPT_FAILED` with no other signal;
- a `kemEk` with an unreduced coefficient (`E2EE_INVALID_KEY`);
- a handshake sent to an initiator;
- a second founding handshake to a responder.

**ML-KEM conformance in CI:** NIST ACVP `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` for ML-KEM-1024 (including the encapsulation- and decapsulation-key checks), the Wycheproof `mlkem_1024_*` files, and the C2SP CCTV ML-KEM-1024 `modulus` and `strcmp` files. CCTV's `unluckysample` vectors are excluded: they target FIPS 203 ipd key generation, and their keys do not match FIPS 203 final. The test also checks noble against `node:crypto` on the same seeds. All run against the pinned `@noble/post-quantum`.

**Reference implementation:** `scripts/ref/` implements v3 from this document alone and must reproduce every vector. For ML-KEM it uses `node:crypto` (OpenSSL 3.5; CI runs Node 24.19), which gives an independent check of keygen and decapsulation.

**Open:** `node:crypto` takes no caller-supplied encapsulation randomness, so it cannot reproduce `kemCt` from the tape.

- The reference implementation therefore checks the initiator's encapsulation by decapsulating the vector's `kemCt` and comparing `SS`.
- **Resolved 2026-12-03:** Node 24.19 `node:crypto` imports a seed-only PKCS#8 ML-KEM-1024 key (OID 2.16.840.1.101.3.4.4.3, private key choice `[0]` with the 64-byte `d ‖ z`), and gives the same `kemEk` as noble on the same seed. The reference implementation therefore does keygen from `kemSeed` independently of noble. Node 22 (OpenSSL 3.0) has no ML-KEM; the differential test skips there, and `verify` runs on Node 24.
