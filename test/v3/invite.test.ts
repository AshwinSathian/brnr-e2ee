// SPEC-2.0 §5.3: the invite commitment `c` and `psk`. `verifyBundle` is the only thing that authenticates a
// bundle, so every bound field is checked, and the verifier must never throw.
import { describe, expect, it } from "vitest";
import fc from "fast-check";
import {
  b64uDecode,
  b64uEncode,
  concat,
  lp,
  u32be,
  utf8,
} from "../../src/codec.js";
import { sha256 } from "../../src/primitives.js";
import { inviteCommitment } from "../../src/v3/invite.js";
import type { Bundle } from "../../src/v3/types.js";
import { expectCode, makeE2ee, RUNS, toHex } from "./helpers.js";

const raw = (s: string) => b64uDecode(s)!;
const conv = "conv-1";
const { e } = makeE2ee("invite");
const device = e.generateIdentity("bob");
const prekey = e.generatePrekey({ conversationId: conv, prekeyId: 9 });
const bundle = e.buildBundle({ device, prekey });

/** SPEC-2.0 §5.3, written out from the text. */
const specC = (conversationId: string, b: Bundle) =>
  sha256(
    concat(
      utf8("e2ee/s3/invite"),
      lp(utf8(conversationId)),
      lp(utf8(b.deviceId)),
      raw(b.boxPk),
      u32be(b.prekeyId),
      raw(b.prekeyPk),
      sha256(raw(b.kemEk)),
      lp(utf8(b.suite)),
    ),
  );

describe("createInvite", () => {
  it("returns c per §5.3 and the prekey's psk", () => {
    const inv = e.createInvite({ conversationId: conv, bundle, prekey });
    expect(inv).toEqual({
      commitment: b64uEncode(specC(conv, bundle)),
      psk: prekey.psk,
    });
    expect(raw(inv.commitment)).toHaveLength(32);
  });

  it("a prekey made for another conversation → E2EE_INVALID_INPUT (a prekey belongs to one conversation, §5.1)", () => {
    expectCode(
      () => e.createInvite({ conversationId: "conv-2", bundle, prekey }),
      "E2EE_INVALID_INPUT",
    );
  });

  it("a bundle not built from the prekey → E2EE_INVALID_INPUT", () => {
    const other = e.generatePrekey({ conversationId: conv, prekeyId: 10 });
    const otherBundle = e.buildBundle({ device, prekey: other });
    expectCode(
      () =>
        e.createInvite({ conversationId: conv, bundle: otherBundle, prekey }),
      "E2EE_INVALID_INPUT",
    );
    // Same id and X25519 key, different ML-KEM key: also refused (SPEC-2.0 §5.3, kemEk check).
    const swapped = { ...bundle, kemEk: otherBundle.kemEk };
    expectCode(
      () => e.createInvite({ conversationId: conv, bundle: swapped, prekey }),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () =>
        e.createInvite({
          conversationId: conv,
          bundle: { ...bundle, prekeyId: 10 },
          prekey,
        }),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () =>
        e.createInvite({
          conversationId: conv,
          bundle: { ...bundle, prekeyPk: other.pk },
          prekey,
        }),
      "E2EE_INVALID_INPUT",
    );
  });

  it("parameter order: conversationId, then bundle (wire), then prekey (state)", () => {
    expectCode(
      () =>
        e.createInvite({
          conversationId: "a b",
          bundle: { v: 9 } as never,
          prekey: null as never,
        }),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () =>
        e.createInvite({
          conversationId: conv,
          bundle: { ...bundle, v: 9 } as never,
          prekey: null as never,
        }),
      "E2EE_UNSUPPORTED_VERSION",
    );
    expectCode(
      () =>
        e.createInvite({
          conversationId: conv,
          bundle,
          prekey: { ...prekey, psk: "x" },
        }),
      "E2EE_INVALID_STATE",
    );
  });
});

describe("verifyBundle", () => {
  const { commitment } = e.createInvite({
    conversationId: conv,
    bundle,
    prekey,
  });
  const ok = (b: unknown, c: unknown = commitment, id: unknown = conv) =>
    e.verifyBundle({
      conversationId: id as string,
      bundle: b as Bundle,
      commitment: c as string,
    });

  it("accepts the bundle, as object or JSON text", () => {
    expect(ok(bundle)).toBe(true);
    expect(ok(JSON.stringify(bundle))).toBe(true);
  });

  it("every bound field, and the conversation, changes c", () => {
    const other = e.buildBundle({
      device: e.generateIdentity("eve"),
      prekey: e.generatePrekey({ conversationId: conv, prekeyId: 11 }),
    });
    for (const k of [
      "deviceId",
      "boxPk",
      "prekeyId",
      "prekeyPk",
      "kemEk",
    ] as const)
      expect(ok({ ...bundle, [k]: other[k] }), k).toBe(false);
    expect(ok(bundle, commitment, "conv-2")).toBe(false);
  });

  it("lp framing: moving bytes between conversationId and deviceId changes c", () => {
    const a = inviteCommitment("ab", { ...bundle, deviceId: "c" });
    const b = inviteCommitment("a", { ...bundle, deviceId: "bc" });
    expect(toHex(a)).not.toBe(toHex(b));
    expect(toHex(inviteCommitment(conv, bundle))).toBe(
      toHex(specC(conv, bundle)),
    );
  });

  it("any single-bit flip in the commitment fails", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 255 }), (bit) => {
        const c = raw(commitment);
        c[bit >> 3]! ^= 1 << (bit & 7);
        return !ok(bundle, b64uEncode(c));
      }),
      { numRuns: Math.min(RUNS, 256) },
    );
  });

  it("returns false, never throws, for malformed or hostile input", () => {
    const thrower = new Proxy(
      {},
      {
        get() {
          throw new Error("boom");
        },
        getPrototypeOf() {
          throw new Error("boom");
        },
      },
    );
    const unreduced = raw(bundle.kemEk);
    unreduced[0] = 0xff;
    unreduced[1] = unreduced[1]! | 0x0f;
    const bad: unknown[][] = [
      [{ ...bundle, kemEk: b64uEncode(unreduced) }],
      [{ ...bundle, v: 2 }],
      [{ ...bundle, suite: "x" }],
      [bundle, commitment + "A"],
      [bundle, commitment.slice(1)],
      [bundle, 42],
      [bundle, commitment, "a b"],
      [bundle, commitment, null],
      [thrower],
      [bundle, thrower],
      ["{"],
    ];
    for (const args of bad) expect(ok(...(args as [unknown]))).toBe(false);
    expect(e.verifyBundle(null as never)).toBe(false);
    expect(e.verifyBundle(thrower as never)).toBe(false);
    fc.assert(
      fc.property(fc.anything(), fc.anything(), fc.anything(), (id, b, c) => {
        const r = e.verifyBundle({
          conversationId: id,
          bundle: b,
          commitment: c,
        } as never);
        return r === false;
      }),
      { numRuns: RUNS },
    );
  });
});
