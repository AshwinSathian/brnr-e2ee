// SPEC-2.0 §12 (SPEC 1.x §14 with MessageV3, a 12-byte nonce and v: 3). Ported from 1.x
// test/unit/report.test.ts.
import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { b64uEncode } from "../../src/codec.js";
import { sha256 } from "../../src/primitives.js";
import { adOf, expectCode, found, party, RUNS, send } from "./helpers.js";

function delivered() {
  const a = party("alice");
  const b = party("bob");
  found(a, b);
  const m = send(a, b, "report me ✓");
  const cand = b.e.acceptSession({
    conversationId: m.ad.conversationId,
    self: b.device,
    message: m,
    lookupPrekey: (id) => b.prekeys.get(id),
  });
  const r = b.e.decrypt({ state: cand, message: m, expectedAd: adOf(a, b) });
  return { b, m, r };
}

describe("report disclosure (§12)", () => {
  it("a valid item (a founding message, with its handshake) verifies; wrong key, plaintext or message fail", () => {
    const { b, m, r } = delivered();
    expect(m.handshake).toBeDefined();
    const d = b.e.buildReportDisclosure([
      {
        envelopeId: "env-1",
        message: m,
        messageKey: r.messageKey,
        plaintext: r.plaintext,
      },
    ]);
    expect(d.v).toBe(3);
    const item = d.items[0]!;
    expect(item.plaintext).toBe("report me ✓");
    expect(b.e.verifyReportDisclosureItem(item)).toBe(true);
    for (const bad of [
      { ...item, messageKey: b64uEncode(new Uint8Array(32)) },
      { ...item, plaintext: "report me ✗" },
      { ...item, plaintext: "report me" },
      { ...item, message: { ...m, header: { ...m.header, n: 1 } } },
      { ...item, message: { ...m, handshake: undefined } },
      { ...item, plaintext: "\ud800" },
      { ...item, envelopeId: "" },
      { ...item, message: "{" as never },
      null,
    ])
      expect(b.e.verifyReportDisclosureItem(bad as never)).toBe(false);
  });

  it("server canonical-payload rule: only JCS payloads are accepted, and digests match", () => {
    const { b, m, r } = delivered();
    const payload = b.e.canonicalJson(m);
    expect(payload === b.e.canonicalJson(b.e.parseMessage(payload))).toBe(true);
    const spaced = JSON.stringify(m, null, 1);
    expect(spaced === b.e.canonicalJson(b.e.parseMessage(spaced))).toBe(false);
    const item = b.e.buildReportDisclosure([
      {
        envelopeId: "e",
        message: m,
        messageKey: r.messageKey,
        plaintext: r.plaintext,
      },
    ]).items[0]!;
    const enc = new TextEncoder();
    expect(sha256(enc.encode(b.e.canonicalJson(item.message)))).toEqual(
      sha256(enc.encode(payload)),
    );
  });

  it("buildReportDisclosure validates its input", () => {
    const { b, m, r } = delivered();
    const ok = {
      envelopeId: "e",
      message: m,
      messageKey: r.messageKey,
      plaintext: r.plaintext,
    };
    for (const items of [
      [],
      null,
      [{ ...ok, plaintext: Uint8Array.of(0xc0, 0xaf) }],
      [{ ...ok, messageKey: new Uint8Array(31) }],
      [{ ...ok, envelopeId: "a b" }],
    ])
      expectCode(
        () => b.e.buildReportDisclosure(items as never),
        "E2EE_INVALID_INPUT",
      );
    expectCode(
      () =>
        b.e.buildReportDisclosure([
          { ...ok, message: { ...m, v: 2 } as never },
        ]),
      "E2EE_UNSUPPORTED_VERSION",
    );
  });
});

describe("verifyReportDisclosureItem on hostile input (SPEC-2.0 §3 boolean verifiers)", () => {
  it("returns false and never throws: arbitrary values, throwing getters and Proxies", () => {
    const { b, m, r } = delivered();
    const item = b.e.buildReportDisclosure([
      {
        envelopeId: "e",
        message: m,
        messageKey: r.messageKey,
        plaintext: r.plaintext,
      },
    ]).items[0]!;
    const boom = () => {
      throw new TypeError("hostile");
    };
    const hostile: unknown[] = [
      new Proxy({}, { get: boom, has: boom, ownKeys: boom }),
      {
        ...item,
        get message() {
          return boom();
        },
      },
      { ...item, message: new Proxy({}, { get: boom, ownKeys: boom }) },
      { ...item, messageKey: { toString: boom } },
    ];
    for (const h of hostile)
      expect(b.e.verifyReportDisclosureItem(h as never)).toBe(false);
    fc.assert(
      fc.property(
        fc.anything(),
        (x) => b.e.verifyReportDisclosureItem(x as never) === false,
      ),
      { numRuns: RUNS },
    );
  });
});
