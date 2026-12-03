// SPEC-2.0 §11: safety numbers v2 from the state. The digests are recomputed here from the spec text;
// the libsignal chain itself is SPEC 1.x §12 and keeps its own vector (vectors/fingerprint.json).
import { describe, expect, it } from "vitest";
import { b64uDecode, concat, lp, u16be, utf8 } from "../../src/codec.js";
import { chain, digits30 } from "../../src/fingerprint.js";
import { jcs } from "../../src/jcs.js";
import { sha256 } from "../../src/primitives.js";
import type { SessionState } from "../../src/v3/types.js";
import { expectCode, found, pair, party, receive, send } from "./helpers.js";

const raw = (s: string) => b64uDecode(s)!;
type S = {
  role: string;
  selfDeviceId: string;
  peerDeviceId: string;
  selfBoxPk: string;
  peerBoxPk: string;
  responderPrekeyDigest: string;
  founding: unknown;
};
const view = (s: SessionState | null) => s as unknown as S;

/** §11 idDigest for the initiator (0x01) and responder (0x02). */
const idDigest = (
  role: 1 | 2,
  deviceId: string,
  boxPk: string,
  tail: Uint8Array,
) =>
  sha256(
    concat(
      utf8("e2ee/s3/fp-id"),
      Uint8Array.of(role),
      lp(utf8(deviceId)),
      raw(boxPk),
      tail,
    ),
  );

/** Fp32(idDigest, deviceId) per SPEC 1.x §12. */
const fp = (digest: Uint8Array, id: string) => chain(digest, id).slice(0, 32);

describe("safetyNumber (§11)", () => {
  const { a, b } = pair("fp");
  const na = a.e.safetyNumber(a.state!);
  const nb = b.e.safetyNumber(b.state!);

  it("both sides show the same digits, and each QR payload verifies on the other side", () => {
    expect(na.digits).toBe(nb.digits);
    expect(na.digits).toMatch(/^\d{60}$/);
    expect(na.groups).toHaveLength(12);
    expect(na.groups.join("")).toBe(na.digits);
    expect(a.e.verifySafetyNumberPayload(na, nb.qrPayload)).toBe(true);
    expect(b.e.verifySafetyNumberPayload(nb, na.qrPayload)).toBe(true);
  });

  it("digits and qrPayload follow §11 and SPEC 1.x §12 from the spec text", () => {
    const s = view(a.state);
    const fA = fp(
      idDigest(1, s.selfDeviceId, s.selfBoxPk, sha256(jcs(s.founding))),
      s.selfDeviceId,
    );
    const fB = fp(
      idDigest(2, s.peerDeviceId, s.peerBoxPk, raw(s.responderPrekeyDigest)),
      s.peerDeviceId,
    );
    expect(na.qrPayload).toEqual(concat(u16be(2), fA, fB));
    expect(nb.qrPayload).toEqual(concat(u16be(2), fB, fA));
    const [x, y] = [digits30(fA), digits30(fB)].sort();
    expect(na.digits).toBe(x! + y!);
  });

  it("a founding by someone holding the invite and the initiator's boxSk (a quantum attacker) changes the number (crypto review 2026-12-04)", () => {
    const x = party("fp-alice");
    const y = party("fp-bob");
    found(x, y);
    const prekey = y.prekeys.get(1)!;
    const bundle = y.e.buildBundle({ device: y.device, prekey });
    const invite = y.e.createInvite({
      conversationId: "conv-1",
      bundle,
      prekey,
    });
    // Mallory has recovered alice's boxSk from boxPk and holds the invite. Alice's founding is dropped.
    const m = party("fp-mallory");
    m.device = x.device;
    m.state = m.e.initiateSession({
      conversationId: "conv-1",
      self: m.device,
      peerBundle: bundle,
      commitment: invite.commitment,
      psk: invite.psk,
    });
    expect(receive(y, x, send(m, y, "hi from mallory"))).toBe(
      "hi from mallory",
    );
    const alice = x.e.safetyNumber(x.state!);
    const bob = y.e.safetyNumber(y.state!);
    expect(bob.digits).not.toBe(alice.digits);
    expect(y.e.verifySafetyNumberPayload(bob, alice.qrPayload)).toBe(false);
  });

  it("a substituted prekey or ML-KEM key changes the number (responderPrekeyDigest)", () => {
    const bent = {
      ...view(a.state),
      responderPrekeyDigest: view(a.state).responderPrekeyDigest.replace(
        /^./,
        (c) => (c === "A" ? "B" : "A"),
      ),
    };
    const nx = a.e.safetyNumber(bent as never);
    expect(nx.digits).not.toBe(nb.digits);
    expect(b.e.verifySafetyNumberPayload(nb, nx.qrPayload)).toBe(false);
  });

  it("works while the initiator is pending; a candidate is refused", () => {
    const x = party("fp-x");
    const y = party("fp-y");
    found(x, y);
    expect(x.e.safetyNumber(x.state!).digits).toMatch(/^\d{60}$/);
    const m = send(x, y, "hi");
    const cand = y.e.acceptSession({
      conversationId: m.ad.conversationId,
      self: y.device,
      message: m,
      lookupPrekey: (id) => y.prekeys.get(id),
    });
    expectCode(() => y.e.safetyNumber(cand), "E2EE_INVALID_STATE");
    receive(y, x, m);
    expect(y.e.safetyNumber(y.state!).digits).toBe(
      x.e.safetyNumber(x.state!).digits,
    );
  });
});

describe("verifySafetyNumberPayload (§11, SPEC 1.x §12)", () => {
  const { a, b } = pair("fpv");
  const na = a.e.safetyNumber(a.state!);
  const nb = b.e.safetyNumber(b.state!);

  it("refuses version 1, our own payload, wrong lengths and flips; never throws", () => {
    const v1 = nb.qrPayload.slice();
    v1[1] = 1;
    expect(a.e.verifySafetyNumberPayload(na, v1)).toBe(false);
    const ourV1 = { ...na, qrPayload: na.qrPayload.slice() };
    ourV1.qrPayload[1] = 1;
    expect(a.e.verifySafetyNumberPayload(ourV1, nb.qrPayload)).toBe(false);
    expect(a.e.verifySafetyNumberPayload(na, na.qrPayload)).toBe(false);
    expect(a.e.verifySafetyNumberPayload(na, nb.qrPayload.slice(1))).toBe(
      false,
    );
    for (const i of [2, 33, 34, 65]) {
      const f = nb.qrPayload.slice();
      f[i]! ^= 1;
      expect(a.e.verifySafetyNumberPayload(na, f), String(i)).toBe(false);
    }
    for (const bad of [null, undefined, "x", [1, 2], {}])
      expect(a.e.verifySafetyNumberPayload(bad as never, bad as never)).toBe(
        false,
      );
  });
});
