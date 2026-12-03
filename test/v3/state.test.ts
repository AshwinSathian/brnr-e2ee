// SPEC-2.0 §9.1-§9.2: parseState and serializeState enforce every invariant, each with its own case.
import { describe, expect, it } from "vitest";
import { b64uEncode } from "../../src/codec.js";
import { x25519PublicKey } from "../../src/primitives.js";
import type { SessionState } from "../../src/v3/types.js";
import { expectCode, makeE2ee } from "./helpers.js";

const { e } = makeE2ee("state");
const conv = "conv-1";
const alice = e.generateIdentity("alice");
const bob = e.generateIdentity("bob");
const prekey = e.generatePrekey({ conversationId: conv, prekeyId: 5 });
const bundle = e.buildBundle({ device: bob, prekey });
const inv = e.createInvite({ conversationId: conv, bundle, prekey });
const init = e.initiateSession({
  conversationId: conv,
  self: alice,
  peerBundle: bundle,
  ...inv,
}) as unknown as Record<string, unknown>;
const key = (n: number) => b64uEncode(new Uint8Array(32).fill(n));
const pk = (n: number) =>
  b64uEncode(x25519PublicKey(new Uint8Array(32).fill(n)));

/** A persisted responder (S4's first decrypt produces these): chains present, no pending. */
const responder: Record<string, unknown> = {
  ...init,
  role: "responder",
  selfDeviceId: "bob",
  peerDeviceId: "alice",
  selfBoxPk: bob.boxPk,
  peerBoxPk: alice.boxPk,
  pending: undefined,
  dhs: { pk: pk(4), sk: key(4) },
  dhr: pk(5),
  cks: key(6),
  ckr: key(7),
  pendingPrekeyDelete: 5,
};
delete responder["pending"];

const parse = (x: unknown) => e.parseState(JSON.stringify(x));
const group = (dh: string, ns: number[]) => ({
  dh,
  keys: ns.map((n) => [n, key(1), "2026-01-01T00:00:00.000Z"]),
});
const [lo, hi] = [pk(1), pk(2)].sort((a, b) =>
  Buffer.compare(Buffer.from(a, "base64url"), Buffer.from(b, "base64url")),
) as [string, string];

describe("parseState / serializeState (§9.2)", () => {
  it("accepts an initiator and a persisted responder, and serializes as JCS", () => {
    expect(parse(init)).toEqual(init);
    expect(parse(responder)).toEqual(responder);
    const text = e.serializeState(init as unknown as SessionState);
    expect(text).toBe(e.canonicalJson(init));
    expect(
      parse({ ...init, skipped: [group(lo, [1, 2]), group(hi, [0])] }),
    ).toBeTruthy();
  });

  const bad: [string, Record<string, unknown>][] = [
    ["self and peer box keys equal", { ...init, peerBoxPk: alice.boxPk }],
    [
      "founding initiator key, initiator",
      {
        ...init,
        founding: {
          ...(init["founding"] as object),
          initiatorBoxPk: bob.boxPk,
        },
      },
    ],
    ["founding initiator key, responder", { ...responder, peerBoxPk: pk(9) }],
    [
      "pending on a responder",
      { ...responder, pending: { createdAt: "2026-01-01T00:00:00.000Z" } },
    ],
    [
      "pendingPrekeyDelete on an initiator",
      { ...init, pendingPrekeyDelete: 5 },
    ],
    ["dhs key pair", { ...init, dhs: { pk: pk(3), sk: key(4) } }],
    ["initiator without cks", { ...init, cks: undefined }],
    ["responder without dhr", { ...responder, dhr: undefined }],
    ["responder without cks", { ...responder, cks: undefined }],
    ["responder without ckr", { ...responder, ckr: undefined }],
    ["ckr without dhr", { ...init, dhr: undefined, ckr: key(8) }],
    [
      "skipped dh order",
      { ...init, skipped: [group(hi, [0]), group(lo, [0])] },
    ],
    [
      "skipped dh repeated",
      { ...init, skipped: [group(lo, [0]), group(lo, [1])] },
    ],
    ["empty skipped group", { ...init, skipped: [group(lo, [])] }],
    ["skipped n order", { ...init, skipped: [group(lo, [2, 1])] }],
    ["skipped n repeated", { ...init, skipped: [group(lo, [1, 1])] }],
    [
      "too many skipped keys",
      {
        ...init,
        skipped: [
          group(
            lo,
            Array.from({ length: 1000 }, (_, i) => i),
          ),
          group(
            hi,
            Array.from({ length: 1001 }, (_, i) => i),
          ),
        ],
      },
    ],
    ["unknown field", { ...init, extra: 1 }],
    ["ns over MAX_INT", { ...init, ns: 2 ** 31 }],
    ["nr negative", { ...init, nr: -1 }],
    ["pn not an integer", { ...init, pn: 1.5 }],
    ["prevRemoteDh over 64", { ...init, prevRemoteDh: Array(65).fill(lo) }],
  ];
  for (const [name, s] of bad)
    it(`refuses: ${name}`, () => {
      expectCode(() => parse(s), "E2EE_INVALID_STATE");
      expectCode(
        () => e.serializeState(s as unknown as SessionState),
        "E2EE_INVALID_STATE",
      );
    });

  it("a candidate responder (no chains) is refused", () => {
    const { dhr: _r, cks: _s, ckr: _c, ...cand } = responder;
    expectCode(() => parse(cand), "E2EE_INVALID_STATE");
  });

  it("version rules: state v and nested founding v", () => {
    expectCode(() => parse({ ...init, v: 2 }), "E2EE_UNSUPPORTED_VERSION");
    expectCode(
      () =>
        parse({ ...init, founding: { ...(init["founding"] as object), v: 2 } }),
      "E2EE_UNSUPPORTED_VERSION",
    );
  });

  it("non-string or invalid JSON → E2EE_INVALID_STATE", () => {
    for (const x of [42, null, init, "{", ""])
      expectCode(() => e.parseState(x as never), "E2EE_INVALID_STATE");
  });

  it("parseState returns a copy", () => {
    const text = JSON.stringify(init);
    const a = e.parseState(text) as unknown as Record<string, unknown>;
    (a["prevRemoteDh"] as string[]).push("x");
    expect(e.parseState(text)).toEqual(init);
  });
});
