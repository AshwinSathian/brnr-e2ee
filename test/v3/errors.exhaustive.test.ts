// SPEC-2.0 §14: every row is driven through the v3 public API. The code list is written out here from
// the spec, not imported, so a code added to or dropped from §14 must change this file.
import { describe, expect, it } from "vitest";
import { b64uDecode, b64uEncode } from "../../src/codec.js";
import { E2EE_ERROR_CODES } from "../../src/errors.js";
import { chachaSeal, hmacSha256 } from "../../src/primitives.js";
import { aadOf, messageKey, pad } from "../../src/v3/ratchet.js";
import { createE2ee } from "../../src/v3/e2ee.js";
import type { MessageV3, SessionState } from "../../src/v3/types.js";
import {
  adOf,
  CONV,
  expectCode,
  found,
  makeE2ee,
  pair,
  party,
  receive,
  scriptedE2ee,
  send,
} from "./helpers.js";

const SPEC_14 = [
  "E2EE_UNSUPPORTED_VERSION",
  "E2EE_UNSUPPORTED_SUITE",
  "E2EE_INVALID_INPUT",
  "E2EE_INVALID_STATE",
  "E2EE_INVALID_KEY",
  "E2EE_IDENTITY_MISMATCH",
  "E2EE_PREKEY_UNKNOWN",
  "E2EE_HANDSHAKE_REQUIRED",
  "E2EE_SESSION_EXISTS",
  "E2EE_SKIP_TOO_LARGE",
  "E2EE_DUPLICATE_MESSAGE",
  "E2EE_DECRYPT_FAILED",
  "E2EE_INVALID_PADDING",
  "E2EE_PLAINTEXT_TOO_LARGE",
  "E2EE_AD_MISMATCH",
  "E2EE_RNG_UNAVAILABLE",
] as const;
const DELETED = [
  "E2EE_BUNDLE_SIGNATURE_INVALID",
  "E2EE_DEVICE_LIST_INVALID",
  "E2EE_SPK_UNKNOWN",
  "E2EE_OTP_UNKNOWN",
  "E2EE_SESSION_CONFLICT",
];
type Code = (typeof SPEC_14)[number];

// Fixtures.
const { e } = makeE2ee("errors-v3");
const bob = e.generateIdentity("bob");
const prekey = e.generatePrekey({ conversationId: CONV, prekeyId: 1 });
const bundle = e.buildBundle({ device: bob, prekey });
const raw = (s: string) => b64uDecode(s)!;
const { a, b } = pair("errors-v3");
const live = send(a, b, "live");

const founding = () => {
  const x = party("errors-x");
  const y = party("errors-y");
  found(x, y);
  return { x, y, m: send(x, y, "f") };
};
const accept = (m: unknown, lookup: (id: number) => unknown) => () => {
  const { y } = founding();
  return y.e.acceptSession({
    conversationId: CONV,
    self: y.device,
    message: m as MessageV3,
    lookupPrekey: lookup as never,
  });
};
const dec =
  (st: SessionState, m: unknown, ad = adOf(a, b)) =>
  () =>
    b.e.decrypt({ state: st, message: m as MessageV3, expectedAd: ad });

const drivers: Record<Code, Array<[string, () => unknown]>> = {
  E2EE_UNSUPPORTED_VERSION: [
    ["bundle v 2", () => e.parseBundle({ ...bundle, v: 2 })],
    ["1.x state", () => e.parseState(JSON.stringify({ v: 2 }))],
  ],
  E2EE_UNSUPPORTED_SUITE: [
    ["bundle suite", () => e.parseBundle({ ...bundle, suite: "x" })],
    ["message suite", () => e.parseMessage({ ...live, suite: "x" })],
  ],
  E2EE_INVALID_INPUT: [
    ["bad deviceId", () => e.generateIdentity("a b")],
    [
      "handshake to an initiator",
      () => {
        const r = send(b, a, "x");
        return a.e.decrypt({
          state: a.state!,
          message: {
            ...r,
            handshake: (a.state as unknown as { founding: unknown }).founding,
          } as MessageV3,
          expectedAd: adOf(b, a),
        });
      },
    ],
    [
      "createInvite with another prekey",
      () =>
        e.createInvite({
          conversationId: CONV,
          bundle,
          prekey: e.generatePrekey({ conversationId: CONV, prekeyId: 2 }),
        }),
    ],
  ],
  E2EE_INVALID_STATE: [
    ["state not JSON", () => e.parseState("{")],
    [
      "serialize a candidate",
      () => {
        const { y, m } = founding();
        return y.e.serializeState(accept(m, (id) => y.prekeys.get(id))());
      },
    ],
    [
      "Ns at 2^31-1",
      () =>
        a.e.encrypt({
          state: { ...a.state!, ns: 2 ** 31 - 1 } as never,
          plaintext: new Uint8Array(1),
          ad: adOf(a, b),
        }),
    ],
  ],
  E2EE_INVALID_KEY: [
    [
      "kemEk fails FIPS 203",
      () => {
        const ek = raw(bundle.kemEk);
        ek[0] = 0xff;
        ek[1] = ek[1]! | 0x0f;
        return e.parseBundle({ ...bundle, kemEk: b64uEncode(ek) });
      },
    ],
  ],
  E2EE_IDENTITY_MISMATCH: [
    [
      "wrong commitment",
      () =>
        e.initiateSession({
          conversationId: CONV,
          self: e.generateIdentity("alice"),
          peerBundle: bundle,
          commitment: b64uEncode(new Uint8Array(32)),
          psk: prekey.psk,
        }),
    ],
  ],
  E2EE_PREKEY_UNKNOWN: [
    [
      "lookup returns nothing",
      () => {
        const { m } = founding();
        return accept(m, () => undefined)();
      },
    ],
  ],
  E2EE_HANDSHAKE_REQUIRED: [
    [
      "no handshake",
      () => {
        const { y, m } = founding();
        const { handshake: _h, ...rest } = m;
        return accept(rest, (id) => y.prekeys.get(id))();
      },
    ],
  ],
  E2EE_SESSION_EXISTS: [
    [
      "another founding on a responder",
      () => {
        const a2 = party("errors-a2");
        a2.device = a.device;
        found(a2, b, 2);
        return dec(b.state!, send(a2, b, "again"))();
      },
    ],
  ],
  E2EE_SKIP_TOO_LARGE: [
    [
      "gap over MAX_SKIP",
      () => {
        const p = pair("errors-skip");
        for (let i = 0; i < 1001; i++) send(p.a, p.b, "dropped");
        return receive(p.b, p.a, send(p.a, p.b, "far"));
      },
    ],
  ],
  E2EE_DUPLICATE_MESSAGE: [
    [
      "replay",
      () => {
        const p = pair("errors-dup");
        const m = send(p.a, p.b, "x");
        receive(p.b, p.a, m);
        return receive(p.b, p.a, m);
      },
    ],
  ],
  E2EE_DECRYPT_FAILED: [
    [
      "tampered ciphertext",
      () => {
        const ct = raw(live.ciphertext);
        ct[0]! ^= 1;
        return dec(b.state!, { ...live, ciphertext: b64uEncode(ct) })();
      },
    ],
    [
      "forged pskTag",
      () => {
        const { y, m } = founding();
        const h = { ...m.handshake!, pskTag: b64uEncode(new Uint8Array(32)) };
        return accept({ ...m, handshake: h }, (id) => y.prekeys.get(id))();
      },
    ],
  ],
  E2EE_INVALID_PADDING: [
    [
      "AEAD ok, padding bad",
      () => {
        const x = party("errors-pad-x");
        const y = party("errors-pad-y");
        found(x, y);
        const s0 = x.state as unknown as { cks: string };
        const m = send(x, y, "x");
        const key = messageKey(
          hmacSha256(raw(s0.cks), Uint8Array.of(1)),
          m.ad,
          x.device.boxPk,
          y.device.boxPk,
        );
        const bad = pad(new Uint8Array(1));
        bad[63] = 1;
        const forged = {
          ...m,
          ciphertext: b64uEncode(chachaSeal(key, raw(m.nonce), bad, aadOf(m))),
        };
        return receive(y, x, forged);
      },
    ],
  ],
  E2EE_PLAINTEXT_TOO_LARGE: [
    [
      "8,193 bytes",
      () =>
        a.e.encrypt({
          state: a.state!,
          plaintext: new Uint8Array(8193),
          ad: adOf(a, b),
        }),
    ],
  ],
  E2EE_AD_MISMATCH: [
    [
      "expectedAd differs",
      () => dec(b.state!, live, { ...adOf(a, b), conversationId: "c2" })(),
    ],
  ],
  E2EE_RNG_UNAVAILABLE: [
    [
      "health check: constant RNG",
      () => createE2ee({ rng: (n: number) => new Uint8Array(n) }),
    ],
    [
      "ek equals dhs",
      () =>
        scriptedE2ee((n) => new Uint8Array(n).fill(9)).initiateSession({
          conversationId: CONV,
          self: e.generateIdentity("alice"),
          peerBundle: bundle,
          commitment: e.createInvite({ conversationId: CONV, bundle, prekey })
            .commitment,
          psk: prekey.psk,
        }),
    ],
  ],
};

describe("SPEC-2.0 §14", () => {
  it("16 codes, all in the shared list, none of them deleted", () => {
    expect(new Set(SPEC_14).size).toBe(16);
    for (const c of SPEC_14) expect(E2EE_ERROR_CODES).toContain(c);
    for (const c of DELETED) expect(SPEC_14).not.toContain(c);
  });

  it("every code has a driver", () => {
    for (const c of SPEC_14)
      expect(drivers[c]?.length ?? 0, c).toBeGreaterThan(0);
  });

  for (const code of SPEC_14)
    for (const [name, fn] of drivers[code])
      it(`${code}: ${name}`, () => expectCode(fn, code));
});
