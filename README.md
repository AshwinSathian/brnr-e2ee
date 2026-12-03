# brnr-e2ee

[![npm](https://img.shields.io/npm/v/brnr-e2ee)](https://www.npmjs.com/package/brnr-e2ee)
[![CI](https://github.com/AshwinSathian/brnr-e2ee/actions/workflows/ci.yml/badge.svg)](https://github.com/AshwinSathian/brnr-e2ee/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/AshwinSathian/brnr-e2ee/badge)](https://scorecard.dev/viewer/?uri=github.com/AshwinSathian/brnr-e2ee)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

End-to-end encryption for one-to-one conversations, in TypeScript. It implements a hybrid post-quantum handshake (X25519 and ML-KEM-1024, in the style of PQXDH) and the Double Ratchet with ChaCha20-Poly1305, on top of the [`@noble`](https://paulmillr.com/noble/) primitives.

> [!WARNING]
> **brnr-e2ee has not had an independent security audit.** It has a byte-exact specification, an independent reference implementation, Wycheproof and known-answer tests, property-based and fuzz tests, and mutation testing, all described below. None of that replaces an audit. Read [THREATMODEL.md](THREATMODEL.md) before you rely on it.

I wrote it for two of my apps, BRNR and lowercase, which both depend on it. It's published so that anyone can read it, check it and use it.

## Contents

- [What it does](#what-it-does)
- [What it doesn't do](#what-it-doesnt-do)
- [Install](#install)
- [Quick start](#quick-start)
- [API](#api)
- [Your responsibilities as a consumer](#your-responsibilities-as-a-consumer)
- [How it is tested](#how-it-is-tested)
- [Supply chain](#supply-chain)
- [Test vectors](#test-vectors)
- [Versioning](#versioning)
- [Contributing](#contributing)
- [Licence](#licence)

## What it does

- **A hybrid handshake.** Three X25519 exchanges and one ML-KEM-1024 encapsulation feed one key, so a recorded conversation stays secret unless both X25519 and ML-KEM-1024 are broken ([SPEC-2.0 §6](SPEC-2.0.md)). Why 1024 and not 768 is in §3.1.
- **Invites instead of signatures.** The conversation's creator makes an invite: a SHA-256 commitment to its bundle and a secret `psk`, handed to the other side outside the server (in BRNR, in the link's fragment). The commitment authenticates the creator and `psk` authenticates the joiner, even against an attacker who knows every X25519 private key ([§5.3](SPEC-2.0.md)).
- **One session per conversation.** The joiner founds it, the creator accepts exactly one founding handshake and then deletes the prekey. A lost session ends the conversation; nothing re-founds it ([§8](SPEC-2.0.md)).
- **The Double Ratchet** with ChaCha20-Poly1305 and a random 12-byte nonce. The header, the handshake and your associated data are bound into the AEAD, message sizes are padded to buckets, and skipped keys are capped and expire ([§7](SPEC-2.0.md)).
- **Safety numbers** computed from the session, covering the founding handshake, and **report disclosure** for moderation ([§11, §12](SPEC-2.0.md)).
- **Strict, typed failure.** Every error is an `E2eeError` with one of 16 codes, inputs are parsed against strict schemas, and a rejected message never changes state ([§14](SPEC-2.0.md)).

It holds no storage and makes no network calls. You give it a `KeyStore`, and `withSession` tells it what to persist and when.

The five runtime dependencies are `@noble/curves`, `@noble/ciphers`, `@noble/hashes`, `@noble/post-quantum` and `zod`, each pinned to an exact version. The build is ESM and CommonJS with type declarations for both, and it runs on Node 22.12 or later, in browsers, and on React Native (Hermes).

## What it doesn't do

These are out of scope ([SPEC-2.0 §2](SPEC-2.0.md)):

- header encryption, sealed sender, and other metadata protection; the server still sees who talks to whom and when;
- a post-quantum ratchet: a state stolen mid-conversation stays readable to a future quantum attacker until the conversation ends;
- multi-device, groups, history sync and key backup;
- message franking and key transparency.

It also doesn't wipe keys from memory, because JavaScript strings can't be wiped, and it makes no constant-time claim for ML-KEM in JavaScript ([§18](SPEC-2.0.md)).

## Install

```sh
npm install --save-exact brnr-e2ee
```

Pin the exact version: a minor release can change local-state bounds, and you'll want to review that before you take it ([Versioning](#versioning)).

On React Native, where `globalThis.crypto` doesn't exist, install a `crypto.getRandomValues` polyfill before anything imports this library, and pass a secure `rng` to `createE2ee`. `@noble/curves` checks for WebCrypto once, when it loads, and uses it to blind secret scalar multiplications ([THREATMODEL item 16](THREATMODEL.md#known-limits-and-accepted-risks)).

## Quick start

Bob opens a conversation and invites Alice; Alice starts the session from his published bundle and sends him a message. This exact code runs in CI as [`test/readme.test.ts`](https://github.com/AshwinSathian/brnr-e2ee/blob/main/test/readme.test.ts).

```ts
import {
  createE2ee,
  E2eeError,
  withSession,
  type KeyStore,
  type Prekey,
  type StoredSession,
} from "brnr-e2ee";

/** A minimal in-memory KeyStore. Real apps use IndexedDB, SQLite or an encrypted file store. */
class MemoryKeyStore implements KeyStore {
  sessions = new Map<string, StoredSession>();
  prekeys = new Map<number, Prekey>();
  private locks = new Map<string, Promise<unknown>>();

  async getSession(conversationId: string) {
    return this.sessions.get(conversationId) ?? null;
  }
  async putSession(
    conversationId: string,
    serialized: string,
    expected: number | null,
    opts: Parameters<KeyStore["putSession"]>[3] = {},
  ) {
    const cur = this.sessions.get(conversationId);
    if ((cur?.version ?? null) !== expected)
      throw new Error("version mismatch");
    const version = (cur?.version ?? 0) + 1;
    // One "transaction": the session and its prekey deletions together.
    this.sessions.set(conversationId, { serialized, version });
    for (const id of opts.deletePrekeyIds ?? []) this.prekeys.delete(id);
    return version;
  }
  async deleteSession(conversationId: string, expected: number) {
    if (this.sessions.get(conversationId)?.version !== expected)
      throw new Error("version mismatch");
    this.sessions.delete(conversationId);
  }
  async getPrekey(id: number) {
    return this.prekeys.get(id);
  }
  async deletePrekey(id: number) {
    this.prekeys.delete(id);
  }
  withLock<T>(conversationId: string, fn: () => Promise<T>) {
    const run = (this.locks.get(conversationId) ?? Promise.resolve()).then(
      fn,
      fn,
    );
    this.locks.set(
      conversationId,
      run.catch(() => undefined),
    );
    return run;
  }
}

const e2ee = createE2ee();
const conversationId = "conv-1";
const alice = e2ee.generateIdentity("alice-laptop");
const bob = e2ee.generateIdentity("bob-phone");
const aliceStore = new MemoryKeyStore();
const bobStore = new MemoryKeyStore();

// Bob opens the conversation: a prekey for it, a bundle for the server, and an invite for Alice.
const prekey = e2ee.generatePrekey({ conversationId, prekeyId: 1 });
bobStore.prekeys.set(prekey.prekeyId, prekey);
const bundle = e2ee.buildBundle({ device: bob, prekey });
const bundleText = JSON.stringify(bundle); // published on the server
const invite = e2ee.createInvite({ conversationId, bundle, prekey }); // sent out of band: QR code or link

const enc = new TextEncoder();
const dec = new TextDecoder();

async function aliceSends(text: string): Promise<string> {
  return withSession(e2ee, aliceStore, conversationId, async (state) => {
    state ??= e2ee.initiateSession({
      conversationId,
      self: alice,
      peerBundle: e2ee.parseBundle(bundleText), // checked against the invite's commitment
      commitment: invite.commitment,
      psk: invite.psk,
    });
    const r = e2ee.encrypt({
      state,
      plaintext: enc.encode(text),
      ad: {
        conversationId,
        senderDeviceId: alice.deviceId,
        recipientDeviceId: bob.deviceId,
      },
    });
    // withSession stores r.state before it returns, so the message is sent only after the state is saved.
    return { state: r.state, result: JSON.stringify(r.message) };
  });
}

async function bobReceives(wire: string): Promise<string | null> {
  return withSession(e2ee, bobStore, conversationId, async (state) => {
    try {
      const message = e2ee.parseMessage(wire);
      const hs = state === null ? message.handshake : undefined;
      const prekey = hs ? await bobStore.getPrekey(hs.prekeyId) : undefined;
      state ??= e2ee.acceptSession({
        conversationId,
        self: bob,
        message,
        lookupPrekey: () => prekey,
      });
      const r = e2ee.decrypt({
        state,
        message,
        expectedAd: {
          conversationId,
          senderDeviceId: alice.deviceId,
          recipientDeviceId: bob.deviceId,
        },
      });
      return { state: r.state, result: dec.decode(r.plaintext) };
    } catch (err) {
      // An error on an incoming message drops that message; the stored session stays as it was.
      if (err instanceof E2eeError) return { state: null, result: null };
      throw err;
    }
  });
}

const wire = await aliceSends("hello bob");
console.log(await bobReceives(wire)); // "hello bob"
```

A real app also ends a conversation by deleting the session and its prekey under the same lock ([SPEC-2.0 §10](SPEC-2.0.md)), and, as SPEC-2.0 §8 recommends, ends a conversation when the device has sent since its last successful decrypt and that decrypt is more than 7 days old. A quiet conversation never ends by this rule.

## API

Everything starts from `createE2ee()`, which returns an object with the protocol functions. The full reference, generated from the type declarations, is at **[ashwinsathian.github.io/brnr-e2ee](https://ashwinsathian.github.io/brnr-e2ee/)**, and [SPEC-2.0.md](SPEC-2.0.md) defines what each function does, byte for byte.

| Area              | Functions                                                                                                                                                             |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keys and invites  | `generateIdentity`, `generatePrekey`, `buildBundle`, `parseBundle`, `createInvite`, `verifyBundle`, `canonicalJson`                                                   |
| Sessions          | `initiateSession`, `acceptSession`, `encrypt`, `decrypt`, `inspectSession`, `parseMessage`, `serializeState`, `parseState`                                            |
| Safety numbers    | `safetyNumber`, `verifySafetyNumberPayload`                                                                                                                           |
| Reports           | `buildReportDisclosure`, `verifyReportDisclosureItem`                                                                                                                 |
| Top-level exports | `createE2ee`, `withSession`, `E2eeError`, `isE2eeError`, `E2EE_ERROR_CODES`, `SUITE`, `SUITES`, `LIMITS`, and the types (`KeyStore`, `MessageV3`, `StoredSession`, …) |

`brnr-e2ee/testing` exports the deterministic RNG, the fingerprint chain and operation counters that the vectors and benchmarks use. It's outside the SemVer guarantees; don't use it in an app. `createE2ee` refuses its RNGs unless you pass `dangerouslyAllowTestRng: true`.

## Your responsibilities as a consumer

The library can only keep its promises if the app around it does its part. [SPEC-2.0 §16](SPEC-2.0.md) is the normative list. You MUST:

1. Provide a cryptographically secure `rng` where `globalThis.crypto` is absent (React Native/Hermes), and install a `globalThis.crypto.getRandomValues` polyfill before the library first loads.
2. Route every encrypt and decrypt through `withSession`, which saves each state before you send.
3. Deliver the invite only through a channel the server can't read, never log it, and delete the joiner's copy once its session is founded.
4. Generate the prekey and invite before showing the link, publish the bundle for the whole conversation, and never rotate the prekey or reuse a `prekeyId`.
5. Never call `initiateSession` on the creator's side.
6. End a conversation only on a local event (§8), never on an error from an incoming message, and never try to re-found it.
7. When a conversation ends, delete its session, prekey and stored invite, and sweep for leftovers at launch.
8. Never send error codes, or their timing, to the server.
9. Enforce a server cap of at least `MAX_WIRE_BYTES`, and require canonical payloads where reports are supported.
10. Never restore session state from a backup, and keep the `KeyStore` out of OS and cloud backup.

## How it is tested

What was done instead of an audit, so you can judge it for yourself:

- **A normative spec.** [SPEC-2.0.md](SPEC-2.0.md) is written so that a second implementation can be built from it alone. [`scripts/ref/`](https://github.com/AshwinSathian/brnr-e2ee/tree/main/scripts/ref) is one, using only `node:crypto` (including its ML-KEM), and CI checks that the two agree on every vector (1,663 checks).
- **Deterministic vectors.** The 16 files in [`vectors/`](https://github.com/AshwinSathian/brnr-e2ee/tree/main/vectors) are regenerated from fixed seeds on every run and must match byte for byte.
- **ML-KEM conformance**: NIST ACVP, Wycheproof and C2SP CCTV vectors for ML-KEM-1024, and a differential test of noble against `node:crypto` on the same seeds.
- **Known-answer tests** from RFC 7748, RFC 5869 and RFC 4231, **Wycheproof** vectors for X25519 and ChaCha20-Poly1305, and libsignal's published values for the fingerprint chain.
- **Property and fuzz tests** with fast-check: a two-party model with crashes, replays and reordering, and mutated input to every parser, `decrypt` and `acceptSession`. `npm run test:release` runs 10,000 cases of each.
- **Mutation testing** with Stryker. The gate is 90% overall and 85% per file.
- **A counted-operation budget** for the worst-case decrypt, and a check that a wrong `psk` fails before any ML-KEM operation.
- **Adversarial reviews** of the spec and the code, done by the author with automated tooling. They're no substitute for an independent reviewer.

## Supply chain

- Five runtime dependencies, pinned exact. [`scripts/check-deps.mjs`](https://github.com/AshwinSathian/brnr-e2ee/blob/main/scripts/check-deps.mjs) fails the build if the list changes or if any package in the production tree has a non-permissive licence.
- No install scripts, here or in any runtime dependency, and CI installs with `--ignore-scripts`.
- Releases are built and published by [`release.yml`](https://github.com/AshwinSathian/brnr-e2ee/blob/main/.github/workflows/release.yml) through npm trusted publishing. There is no npm token to steal, and every version carries a provenance attestation that ties the tarball to the commit and the workflow run. Check it with:

  ```sh
  npm audit signatures
  ```

- Each GitHub release has the same tarball attached, with its SHA-256.
- Workflow actions are pinned to commit SHAs and audited with zizmor; gitleaks, semgrep and OSV-Scanner run on every push to `main` and on every pull request.

## Test vectors

The vectors ship in the package, so another implementation can test against them without cloning this repo:

```ts
import x3dh from "brnr-e2ee/vectors/x3dh-v3.json" with { type: "json" };
```

Each file starts with a `description`. Most hold a list of `cases` with inputs and expected outputs; the conversation vectors hold `parties` and a list of `events` to replay in order. [SPEC-2.0 §13](SPEC-2.0.md) describes the deterministic RNG the vectors were generated with.

## Versioning

The package follows SemVer, and the wire format is versioned separately ([SPEC-2.0 §17](SPEC-2.0.md)):

- 2.0 implements one suite, `x25519-mlkem1024-chacha20poly1305-sha256-v3`, and reads no 1.x state or message;
- any change to a label, KDF input, primitive or wire limit is a new suite and a new major version;
- changes that only bound local state are minor.

Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Contributing

Bug reports, questions about the spec, and pull requests are welcome; [CONTRIBUTING.md](CONTRIBUTING.md) explains how to set up and what the checks expect. Please report security issues privately, as [SECURITY.md](SECURITY.md) describes, and not in a public issue.

## Licence

[MIT](LICENSE) © Ashwin Sathian
