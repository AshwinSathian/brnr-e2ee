// End to end (SPEC-2.0 §5-§10, §16): two devices, each with its own KeyStore, talk only through the
// public API and withSession, as an app would: invite out of band, founding, lossy delivery, restarts,
// and ending the conversation.
import { describe, expect, it } from "vitest";
import { createE2ee } from "../../src/v3/e2ee.js";
import { withSession } from "../../src/v3/withSession.js";
import { E2eeError } from "../../src/errors.js";
import type {
  AssociatedData,
  DeviceIdentity,
  E2ee,
  Invite,
  MessageV3,
} from "../../src/v3/types.js";
import { drbgRng } from "../../src/drbg.js";
import { seedFrom, testClock } from "./helpers.js";
import { MemStore } from "./store.js";

const CONV = "chat-7";
const clock = testClock();

class Device {
  e: E2ee;
  constructor(
    readonly name: string,
    readonly store: MemStore,
    public device: DeviceIdentity,
    private boot = 0,
  ) {
    this.e = Device.engine(name, boot);
  }
  static engine(name: string, boot: number): E2ee {
    const { rng } = drbgRng(seedFrom(`${name}/${boot}`), "e2ee/v3/test");
    return createE2ee({ rng, now: clock.now, dangerouslyAllowTestRng: true });
  }
  static create(name: string): Device {
    const e = Device.engine(name, 0);
    return new Device(name, new MemStore(false), e.generateIdentity(name));
  }
  /** A process restart: a new engine, the same store and identity. */
  restart(): void {
    this.boot += 1;
    this.e = Device.engine(this.name, this.boot);
  }

  ad(to: Device): AssociatedData {
    return {
      conversationId: CONV,
      senderDeviceId: this.device.deviceId,
      recipientDeviceId: to.device.deviceId,
    };
  }

  /** Creator: a prekey for this conversation, its bundle (to the server) and the invite (out of band). */
  async invite(prekeyId: number) {
    const prekey = this.e.generatePrekey({
      conversationId: CONV,
      prekeyId: prekeyId,
    });
    this.store.prekeys.set(prekeyId, prekey);
    const bundle = this.e.buildBundle({ device: this.device, prekey });
    const invite = this.e.createInvite({
      conversationId: CONV,
      bundle,
      prekey,
    });
    // The server sees the bundle as JSON text.
    return { bundle: JSON.stringify(bundle), invite, prekey };
  }

  /** Joiner: verify the served bundle against the invite and found the session. */
  async join(bundleText: string, invite: Invite): Promise<void> {
    await withSession(this.e, this.store, CONV, async (state) => {
      expect(state).toBeNull();
      const s = this.e.initiateSession({
        conversationId: CONV,
        self: this.device,
        peerBundle: bundleText as never,
        commitment: invite.commitment,
        psk: invite.psk,
      });
      return { state: s, result: undefined };
    });
  }

  /** Persist before sending (§10). */
  send(to: Device, text: string): Promise<string> {
    return withSession(this.e, this.store, CONV, async (state) => {
      const r = this.e.encrypt({
        state: state!,
        plaintext: new TextEncoder().encode(text),
        ad: this.ad(to),
      });
      return { state: r.state, result: JSON.stringify(r.message) };
    });
  }

  /** Receive: accept when there is no state (pre-loading the prekey), then decrypt. */
  receive(from: Device, wire: string): Promise<string> {
    return withSession(this.e, this.store, CONV, async (state) => {
      const m = JSON.parse(wire) as MessageV3;
      const prekey =
        state === null && m.handshake
          ? await this.store.getPrekey(m.handshake.prekeyId)
          : undefined;
      const st =
        state ??
        this.e.acceptSession({
          conversationId: CONV,
          self: this.device,
          message: wire as never,
          lookupPrekey: () => prekey,
        });
      const r = this.e.decrypt({
        state: st,
        message: wire as never,
        expectedAd: from.ad(this),
      });
      return {
        state: r.state,
        result: new TextDecoder().decode(r.plaintext),
      };
    });
  }

  /** §10 "Ending a conversation". */
  async end(prekeyId: number): Promise<void> {
    await this.store.withLock(CONV, async () => {
      const s = await this.store.getSession(CONV);
      if (s) await this.store.deleteSession(CONV, s.version);
      await this.store.deletePrekey(prekeyId);
    });
  }
}

const code = async (p: Promise<unknown>) => {
  try {
    await p;
    return "ok";
  } catch (e) {
    if (!(e instanceof E2eeError)) throw e;
    return e.code;
  }
};

describe("conversation e2e", () => {
  it("invite, founding, lossy two-way chat, restarts, then the prekey is gone", async () => {
    const bob = Device.create("bob"); // creator
    const alice = Device.create("alice"); // joiner
    const { bundle, invite, prekey } = await bob.invite(1);
    await alice.join(bundle, invite);

    // The first founding message is lost; the resend (still carrying the handshake) founds it.
    await alice.send(bob, "lost");
    const w1 = await alice.send(bob, "hi bob");
    expect(JSON.parse(w1).handshake).toBeDefined();
    expect(await bob.receive(alice, w1)).toBe("hi bob");
    expect(bob.store.prekeys.has(1)).toBe(false);

    // §8 consumer rule: the responder answers at once, ending the initiator's pending phase.
    expect(await alice.receive(bob, await bob.send(alice, "ack"))).toBe("ack");
    expect(JSON.parse(await alice.send(bob, "x")).handshake).toBeUndefined();

    // Lossy, reordered traffic with restarts on both sides.
    const queue: Array<[Device, Device, string, string]> = [];
    for (let i = 0; i < 40; i++) {
      const [from, to] = i % 3 === 0 ? [bob, alice] : [alice, bob];
      const text = `${from.name}-${i}`;
      queue.push([from, to, await from.send(to, text), text]);
      if (i % 7 === 0) (i % 2 ? alice : bob).restart();
    }
    const delivered: string[] = [];
    for (const [i, [from, to, wire, text]] of [...queue.entries()].reverse()) {
      if (i % 5 === 4) continue; // dropped
      expect(await to.receive(from, wire)).toBe(text);
      delivered.push(text);
      // A replay is a duplicate and changes nothing.
      expect(await code(to.receive(from, wire))).toBe("E2EE_DUPLICATE_MESSAGE");
    }
    expect(delivered.length).toBeGreaterThan(25);
    // The stored session never holds the prekey's secrets (§6.4 step 7, §7.2).
    const stored = JSON.stringify(bob.store.sessions.get(CONV));
    for (const secret of [prekey.sk, prekey.psk, prekey.kemSeed])
      expect(stored).not.toContain(secret);
  });

  it("liveness: a responder that lost its state after accepting fails new founding attempts with PREKEY_UNKNOWN", async () => {
    const bob = Device.create("bob2");
    const alice = Device.create("alice2");
    const { bundle, invite } = await bob.invite(1);
    await alice.join(bundle, invite);
    const w = await alice.send(bob, "hi");
    expect(await bob.receive(alice, w)).toBe("hi");
    // Bob loses the session (reinstall without backup): the prekey is already gone.
    bob.store.sessions.clear();
    expect(await code(bob.receive(alice, await alice.send(bob, "again")))).toBe(
      "E2EE_PREKEY_UNKNOWN",
    );
  });

  it("a second joiner with the same invite gets E2EE_SESSION_EXISTS at the creator", async () => {
    const bob = Device.create("bob3");
    const alice = Device.create("alice3");
    const { bundle, invite } = await bob.invite(1);
    await alice.join(bundle, invite);
    expect(await bob.receive(alice, await alice.send(bob, "first"))).toBe(
      "first",
    );
    // The invite leaked to another device using alice's identity (the server can replay identities).
    const mallory = new Device("alice3", new MemStore(false), alice.device);
    mallory.restart();
    await mallory.join(bundle, invite);
    expect(
      await code(bob.receive(mallory, await mallory.send(bob, "me too"))),
    ).toBe("E2EE_SESSION_EXISTS");
  });

  it("ending the conversation deletes the session and the prekey", async () => {
    const bob = Device.create("bob4");
    const alice = Device.create("alice4");
    const { bundle, invite } = await bob.invite(1);
    await alice.join(bundle, invite);
    expect(await bob.receive(alice, await alice.send(bob, "hi"))).toBe("hi");
    expect(bob.store.sessions.size).toBe(1);
    await bob.end(1);
    expect(bob.store.prekeys.size).toBe(0);
    expect(bob.store.sessions.size).toBe(0);
    // Alice is still pending, so her next message carries the handshake, and bob has nothing to accept it with.
    expect(await code(bob.receive(alice, await alice.send(bob, "late")))).toBe(
      "E2EE_PREKEY_UNKNOWN",
    );
  });
});
