// The README example, kept runnable. If this file changes, update README.md to match.
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  createE2ee,
  E2eeError,
  withSession,
  type KeyStore,
  type Prekey,
  type StoredSession,
} from "../src/index.js";

// README:begin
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
// README:end

it("README.md carries this example verbatim", () => {
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const self = readFileSync(new URL(import.meta.url), "utf8");
  const snippet = self
    .slice(
      self.indexOf("// README:begin\n") + 16,
      self.indexOf("// README:end"),
    )
    .trimEnd();
  expect(readme).toContain(snippet);
});

it("README example runs", async () => {
  expect(await bobReceives(await aliceSends("hello bob"))).toBe("hello bob");
  // Accepting the handshake deletes the prekey with the first stored session.
  expect(bobStore.prekeys.size).toBe(0);
  expect(await bobReceives(await aliceSends("second"))).toBe("second");
  expect(await bobReceives("not a message")).toBeNull();
  expect(await bobReceives(await aliceSends("third"))).toBe("third");
});
