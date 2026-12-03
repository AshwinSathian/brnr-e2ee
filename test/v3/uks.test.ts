// SPEC-2.0 §6.2: unknown-key-share and substitution. A party who changes who or what the handshake is
// about either fails a check or ends up with a key the honest peer does not have.
import { describe, expect, it } from "vitest";
import { b64uDecode, b64uEncode } from "../../src/codec.js";
import { hkdfSha256, ops, x25519Dh } from "../../src/primitives.js";
import { inviteCommitment } from "../../src/v3/invite.js";
import { withSession } from "../../src/v3/withSession.js";
import { utf8 } from "../../src/codec.js";
import { SUITE } from "../../src/v3/constants.js";
import type {
  AssociatedData,
  Handshake,
  MessageV3,
  SessionState,
} from "../../src/v3/types.js";
import { adOf, expectCode, makeE2ee, party, send } from "./helpers.js";
import { MemStore } from "./store.js";

const raw = (s: string) => b64uDecode(s)!;
type S = {
  rk: string;
  cks?: string;
  founding: Handshake;
  dhs: { pk: string; sk: string };
};
const view = (s: SessionState) => s as unknown as S;

const { e } = makeE2ee("uks");
const conv = "conv-1";
const alice = e.generateIdentity("alice");
const bob = e.generateIdentity("bob");
const mallory = e.generateIdentity("mallory");
const prekey = e.generatePrekey({ conversationId: conv, prekeyId: 3 });
const bundle = e.buildBundle({ device: bob, prekey });
const invite = e.createInvite({ conversationId: conv, bundle, prekey });
const init = e.initiateSession({
  conversationId: conv,
  self: alice,
  peerBundle: bundle,
  commitment: invite.commitment,
  psk: invite.psk,
});

const message = (ad: AssociatedData, h = view(init).founding): MessageV3 => ({
  v: 3,
  suite: SUITE,
  header: { dh: view(init).dhs.pk, pn: 0, n: 0 },
  nonce: b64uEncode(new Uint8Array(12)),
  ciphertext: b64uEncode(new Uint8Array(80)),
  ad,
  handshake: h,
});
const ad = (over: Partial<AssociatedData> = {}): AssociatedData => ({
  conversationId: conv,
  senderDeviceId: "alice",
  recipientDeviceId: "bob",
  ...over,
});
const accept = (m: MessageV3, self = bob, c = conv, pk = prekey) =>
  view(
    e.acceptSession({
      conversationId: c,
      self,
      message: m,
      lookupPrekey: (id) => (id === 3 ? pk : undefined),
    }),
  );

/** The initiator's first sending chain, as the responder would derive it from its candidate. */
const responderView = (rk: string) => {
  const o = hkdfSha256(
    raw(rk),
    x25519Dh(raw(prekey.sk), raw(view(init).dhs.pk)),
    utf8("e2ee/s3/rk"),
    64,
  );
  return b64uEncode(o.slice(32));
};

describe("unknown key share (§6.2)", () => {
  it("the honest responder reaches the initiator's chain", () => {
    expect(responderView(accept(message(ad())).rk)).toBe(view(init).cks);
  });

  it("a relayed founding message with another sender id gives a different key", () => {
    // Mallory relays Alice's handshake under its own device id. The responder accepts it as from
    // "mallory", but A.deviceId is in info, so it cannot read Alice's messages, nor Alice its.
    const r = accept(message(ad({ senderDeviceId: "mallory" })));
    expect(responderView(r.rk)).not.toBe(view(init).cks);
  });

  it("another responder identity holding the same prekey derives a different key", () => {
    // IK_B and B.deviceId are in info, and DH2 uses IK_B.
    const r = accept(message(ad({ recipientDeviceId: "mallory" })), mallory);
    expect(responderView(r.rk)).not.toBe(view(init).cks);
  });

  it("moving the handshake to another conversation: the prekey is not that conversation's; a relabelled copy still fails at the tag", () => {
    const moved = message(ad({ conversationId: "conv-2" }));
    expectCode(() => accept(moved, bob, "conv-2"), "E2EE_PREKEY_UNKNOWN");
    // pskTag binds conversationId, so it stops this even if a store hands back a relabelled record.
    const relabelled = { ...prekey, conversationId: "conv-2" };
    expectCode(
      () => accept(moved, bob, "conv-2", relabelled),
      "E2EE_DECRYPT_FAILED",
    );
  });

  it("a handshake addressed to another device is refused before key work", () => {
    expectCode(
      () => accept(message(ad({ recipientDeviceId: "carol" }))),
      "E2EE_AD_MISMATCH",
    );
  });
});

describe("bundle substitution (§5.3, §6.3 step 1)", () => {
  const mPrekey = e.generatePrekey({ conversationId: conv, prekeyId: 3 });
  const mBundle = e.buildBundle({ device: mallory, prekey: mPrekey });
  const start = (peerBundle: unknown) =>
    e.initiateSession({
      conversationId: conv,
      self: alice,
      peerBundle: peerBundle as never,
      commitment: invite.commitment,
      psk: invite.psk,
    });

  it("the server cannot swap in its own bundle, identity, prekey or ML-KEM key", () => {
    expectCode(() => start(mBundle), "E2EE_IDENTITY_MISMATCH");
    for (const k of ["boxPk", "prekeyPk", "kemEk", "deviceId"] as const)
      expectCode(
        () => start({ ...bundle, [k]: mBundle[k] }),
        "E2EE_IDENTITY_MISMATCH",
      );
  });

  it("the server cannot stand in for the initiator without the psk", () => {
    // Mallory has the bundle but not the invite's psk: a commitment it makes itself fails verifyBundle,
    // and a guessed psk fails the responder's tag.
    const m = e.initiateSession({
      conversationId: conv,
      self: mallory,
      peerBundle: bundle,
      commitment: invite.commitment,
      psk: b64uEncode(new Uint8Array(32).fill(7)),
    });
    expectCode(
      () =>
        accept(message(ad({ senderDeviceId: "mallory" }), view(m).founding)),
      "E2EE_DECRYPT_FAILED",
    );
  });
});

describe("cross-conversation founding (security review 2026-12-04, §5.1, §6.4 step 4)", () => {
  // The creator has two unfounded conversations: X (invite for Alice) and Y (invite for Mallory).
  // Mallory holds only invite Y. She commits to Y's public bundle under conversation X herself (the
  // commitment is a hash of public data) and founds X with psk_Y.
  async function attack() {
    const creator = party("xconv-creator");
    const mallory = party("xconv-mallory");
    const store = new MemStore();
    const prekeys = (["conv-X", "conv-Y"] as const).map((conversationId, i) => {
      const p = creator.e.generatePrekey({ conversationId, prekeyId: i + 1 });
      store.prekeys.set(i + 1, p);
      return p;
    });
    const pkY = prekeys[1]!;
    const bundleY = creator.e.buildBundle({
      device: creator.device,
      prekey: pkY,
    });
    const invY = creator.e.createInvite({
      conversationId: "conv-Y",
      bundle: bundleY,
      prekey: pkY,
    });
    mallory.state = mallory.e.initiateSession({
      conversationId: "conv-X",
      self: mallory.device,
      peerBundle: bundleY,
      commitment: b64uEncode(inviteCommitment("conv-X", bundleY)),
      psk: invY.psk,
    });
    const m = send(mallory, creator, "hi, I am Alice", "conv-X");
    const kem0 = ops.kemKeygen + ops.kemDecaps;
    let caught: unknown = null;
    try {
      await withSession(creator.e, store, "conv-X", async (st) => {
        const pk = await store.getPrekey(m.handshake!.prekeyId);
        const cand =
          st ??
          creator.e.acceptSession({
            conversationId: "conv-X",
            self: creator.device,
            message: m,
            lookupPrekey: () => pk,
          });
        const r = creator.e.decrypt({
          state: cand,
          message: m,
          expectedAd: adOf(mallory, creator, "conv-X"),
        });
        return { state: r.state, result: r.plaintext };
      });
    } catch (err) {
      caught = err;
    }
    return { store, caught, kemOps: ops.kemKeygen + ops.kemDecaps - kem0 };
  }

  it("is refused with E2EE_PREKEY_UNKNOWN before any ML-KEM work; nothing is stored and Y's prekey survives", async () => {
    const { store, caught, kemOps } = await attack();
    expect((caught as { code?: string } | null)?.code).toBe(
      "E2EE_PREKEY_UNKNOWN",
    );
    expect(kemOps).toBe(0);
    expect(store.sessions.size).toBe(0);
    expect([...store.prekeys.keys()]).toEqual([1, 2]);
  });
});
