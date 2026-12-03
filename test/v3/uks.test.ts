// SPEC-2.0 §6.2: unknown-key-share and substitution. A party who changes who or what the handshake is
// about either fails a check or ends up with a key the honest peer does not have.
import { describe, expect, it } from "vitest";
import { b64uDecode, b64uEncode } from "../../src/codec.js";
import { hkdfSha256, x25519Dh } from "../../src/primitives.js";
import { utf8 } from "../../src/codec.js";
import { SUITE } from "../../src/v3/constants.js";
import type {
  AssociatedData,
  Handshake,
  MessageV3,
  SessionState,
} from "../../src/v3/types.js";
import { expectCode, makeE2ee } from "./helpers.js";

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
const prekey = e.generatePrekey(3);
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
const accept = (m: MessageV3, self = bob, c = conv) =>
  view(
    e.acceptSession({
      conversationId: c,
      self,
      message: m,
      lookupPrekey: (id) => (id === 3 ? prekey : undefined),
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

  it("moving the handshake to another conversation fails at the tag", () => {
    expectCode(
      () => accept(message(ad({ conversationId: "conv-2" })), bob, "conv-2"),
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
  const mPrekey = e.generatePrekey(3);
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
