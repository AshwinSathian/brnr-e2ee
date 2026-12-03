# Threat model

This document says what `brnr-e2ee` 2.0 protects, against whom, and where it stops. SPEC.md is the normative protocol; section numbers below refer to it. **The library has had no independent security audit.**

## Assets

- Message plaintext and the message keys that protect it.
- Long-term keys: each device's X25519 box key, and the conversation's prekey (an X25519 key, an ML-KEM-1024 seed and a `psk`).
- The invite: the commitment `c` and the secret `psk` the creator hands to the joiner (§5.3).
- Session state: root, chain and skipped message keys.
- The binding between a conversation, its two devices and their keys.

## Adversaries

| Adversary                             | Can                                                                        | The library aims to                                                                                                                                           |
| ------------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Network or message server (active)    | Read, drop, delay, reorder, replay and forge any message; serve any bundle | Keep plaintext confidential and authentic; detect replays inside the retained window; never found a session from a bundle the invite didn't commit to         |
| Harvest-now, decrypt-later            | Record everything today and break X25519 later with a quantum computer     | Keep recorded conversations confidential: every root key depends on the ML-KEM-1024 secret (§6.2)                                                             |
| Quantum attacker during the handshake | Know every X25519 private key while the conversation is being founded      | Authenticate both sides anyway, through `c` and `psk`, against anyone who doesn't hold the invite (§5.3, §6)                                                  |
| Holder of the invite                  | Act as the joiner                                                          | Nothing in the protocol stops this; comparing safety numbers detects it (§11)                                                                                 |
| Peer device                           | Send any message it can encrypt                                            | Not crash, corrupt state or exhaust memory beyond the limits of §15                                                                                           |
| Later compromise of a device          | Read current state and long-term keys                                      | Forward secrecy for messages whose keys were already deleted; post-compromise security against a classical attacker once the peer completes a DH ratchet step |

Local malware, a compromised OS, and physical access to an unlocked device are out of scope.

## What the design provides

- **Hybrid key agreement.** Three X25519 exchanges and one ML-KEM-1024 encapsulation feed `SK` (§6.2). A recorded conversation stays confidential unless both X25519 and ML-KEM-1024 are broken.
- **Authentication without signatures.** The creator is authenticated by `c`, a SHA-256 commitment to its bundle delivered outside the server; the joiner by `psk`, which enters the handshake and is checked through `pskTag` before any ML-KEM operation (§5.3, §6.4). Both hold against an attacker who knows every X25519 private key, as long as the attacker doesn't hold the invite.
- **One session per conversation.** Only the joiner founds a session, and the creator accepts exactly one founding handshake, bound to the conversation's own prekey (§6.4, §8). The prekey is deleted once the session is durable, so a device stolen afterwards can't decrypt a recorded handshake (§10).
- **Message confidentiality and integrity.** The Double Ratchet (§7) with ChaCha20-Poly1305 and a random 12-byte nonce. The AEAD covers the header, the handshake and the associated data, which names the conversation and both devices.
- **Replay detection** inside the retained window: receive counters and skipped keys (§7.7). A replay never changes state.
- **Safety numbers** computed from the session, covering the founding handshake, so a stolen invite or a substituted key shows up when the two people compare them (§11).
- **Strict input handling.** Canonical base64url, exact lengths, strict schemas, the FIPS 203 check on ML-KEM keys, a size cap before JSON parsing, and typed errors only (§3, §14).
- **Crash safety.** The prekey is deleted only after the session that used it is durable, and a deletion interrupted by a crash is retried on the next `withSession` call (§10).

## Known limits and accepted risks

1. **No independent audit.** That covers this protocol and `@noble/post-quantum`, which has never been audited independently either. The adversarial reviews were automated and run by the author.
2. **No post-quantum post-compromise security.** There is no post-quantum ratchet. A state stolen mid-conversation stays readable, to an attacker with a future quantum computer, until the conversation ends (§18).
3. **The invite is a bearer secret.** Anyone holding it can be the joiner. Against a holder of the invite, the joiner is authenticated only by its X25519 identity classically, and only by comparing safety numbers against a quantum attacker (§11, §18).
4. **The web app's host can read the invite.** On the web, whoever serves the JavaScript can read the URL fragment, and so the invite. The quantum-resistant authentication holds against the network and the message server, not against the web app's host.
5. **A lost session ends the conversation.** Nothing re-founds a session (§8). An app that loses its state, or never gets the founding message, has to start a new conversation.
6. **No measurement on a low-end device.** ML-KEM-1024 in pure JavaScript under Hermes is estimated at 75-180 ms per operation on a Cortex-A53-class phone, scaled from `--jitless` V8 measurements. Hermes itself was never measured.
7. **No constant-time claim for ML-KEM in JavaScript.** The noble README says so. Local timing attackers are out of scope.
8. **No memory zeroisation.** Keys pass through JavaScript strings, which can't be wiped.
9. **Metadata is visible.** The server sees who talks to whom, when, and message sizes (bucketed, §7.5). There is no header encryption or sealed sender (§2).
10. **Report disclosure is not franking.** A disclosure reveals one message's key and plaintext. It doesn't prove authorship cryptographically (§12).
11. **State rollback.** The library can't detect a state restored from a backup, and `withSession`'s version check doesn't catch a full restore. A restored receiver accepts already-delivered messages again, so the server can replay them. A restored sender reuses message keys for new plaintexts (the random nonce keeps every key and nonce pair distinct, but a report disclosure of one message also opens its twin). A restored state brings back deleted chain and skipped keys, which undoes forward secrecy for whoever holds the backup. Consumers must keep the `KeyStore` out of backups (§16 item 10).
12. **Error codes reveal local state.** For example, `E2EE_DUPLICATE_MESSAGE` and `E2EE_PREKEY_UNKNOWN` say what a device holds. Consumers must never send codes or their timing to the server (§16 item 8).
13. **Release pipeline.** Each release is built and published by `.github/workflows/release.yml` through npm trusted publishing, so no long-lived npm token exists, and every tarball carries a Sigstore provenance attestation naming the commit and workflow run that built it. Provenance says where a tarball was built, not that its source is safe: anyone who controls the owner's GitHub account, or can change the workflow on `main`, can publish. The npm trust is tied to the workflow file, not to a branch, so a workflow changed on any branch could publish if the `npm` environment let it run. The `npm` environment only accepts `v*.*.*` tags, only admins can create those tags, and the publish job waits for the owner's approval. Builds aren't reproduced on a second, independent machine.
14. **Side-channel blinding depends on WebCrypto.** `@noble/curves` probes `globalThis.crypto.getRandomValues` once at load and uses it to blind secret scalar multiplications. Where it's missing (for example Hermes without a polyfill installed before the library loads), noble falls back to its unblinded constant-time path. The `rng` passed to `createE2ee` is used only for the library's own draws (§13).
15. **The RNG is trusted.** `createE2ee` refuses the test RNGs unless `dangerouslyAllowTestRng` is set (a wrapped test RNG, for example `rng.bind(null)`, isn't recognised), runs a health check, and catches some repeated draws, but it can't tell a weak or predictable RNG from a good one (§13).

## Consumer responsibilities

The guarantees above hold only if consumers follow SPEC.md §16. The ones with security impact:

- deliver the invite only through a channel the server can't read, and never log it (item 3);
- never call `initiateSession` on the creator's side, and never re-found a conversation (items 5, 6);
- persist state before sending, and route every operation through `withSession` (item 2);
- delete the session, prekey and stored invite when the conversation ends (item 7);
- keep the `KeyStore` out of backups (item 10);
- provide a secure RNG where `globalThis.crypto` is missing (item 1).
