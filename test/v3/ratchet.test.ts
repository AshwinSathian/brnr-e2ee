// SPEC-2.0 §7.1-§7.5: KDFs, message key, AAD and padding, each against the spec text.
// Padding is SPEC 1.x §7.5 unchanged; its unit tests are ported from 1.x test/protocol/ratchet.test.ts.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { concat, utf8 } from "../../src/codec.js";
import { jcs } from "../../src/jcs.js";
import { hkdfSha256, hmacSha256, ops, sha256 } from "../../src/primitives.js";
import { LIMITS, SUITE } from "../../src/v3/constants.js";
import {
  aadOf,
  kdfCk,
  kdfRk,
  messageKey,
  pad,
  unpad,
} from "../../src/v3/ratchet.js";
import { expectCode, RUNS, toHex } from "./helpers.js";

const bytes = fc.uint8Array({ minLength: 32, maxLength: 32 });
const ZERO32 = new Uint8Array(32);
const key = (n: number) => new Uint8Array(32).fill(n);
const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");

describe("KDFs (§7.1)", () => {
  it("KDF_RK = HKDF(salt = rk, ikm = dh, 'e2ee/s3/rk', 64), split 32 | 32", () => {
    fc.assert(
      fc.property(bytes, bytes, (rk, dh) => {
        const o = hkdfSha256(rk, dh, utf8("e2ee/s3/rk"), 64);
        const [a, b] = kdfRk(rk, dh);
        return (
          toHex(a) === toHex(o.slice(0, 32)) && toHex(b) === toHex(o.slice(32))
        );
      }),
      { numRuns: Math.min(RUNS, 100) },
    );
  });

  it("KDF_CK = (HMAC(ck, 0x02), HMAC(ck, 0x01)), counted", () => {
    const before = ops.kdfCk;
    const [next, mk] = kdfCk(key(1));
    expect(ops.kdfCk - before).toBe(1);
    expect(next).toEqual(hmacSha256(key(1), Uint8Array.of(2)));
    expect(mk).toEqual(hmacSha256(key(1), Uint8Array.of(1)));
  });
});

describe("message key and AAD (§7.3)", () => {
  const ad = {
    conversationId: "c",
    senderDeviceId: "a",
    recipientDeviceId: "b",
  };
  const [ikA, ikB] = [b64(key(2)), b64(key(3))];

  it("mk' = HKDF(0^32, mk, 'e2ee/s3/mk' ‖ SHA-256(JCS(ad) ‖ IK_A ‖ IK_B), 32)", () => {
    const adHash = sha256(concat(jcs(ad), key(2), key(3)));
    expect(messageKey(key(1), ad, ikA, ikB)).toEqual(
      hkdfSha256(ZERO32, key(1), concat(utf8("e2ee/s3/mk"), adHash), 32),
    );
  });

  it("mk' binds the ad and the order of the identity keys", () => {
    const k = toHex(messageKey(key(1), ad, ikA, ikB));
    expect(toHex(messageKey(key(1), ad, ikB, ikA))).not.toBe(k);
    expect(
      toHex(messageKey(key(1), { ...ad, recipientDeviceId: "c" }, ikA, ikB)),
    ).not.toBe(k);
  });

  it("aad = JCS({ v, suite, ad, header, handshake? }); handshake only when present", () => {
    const header = { dh: ikA, pn: 1, n: 2 };
    const m = { v: 3 as const, suite: SUITE, ad, header };
    expect(new TextDecoder().decode(aadOf(m))).toBe(
      `{"ad":{"conversationId":"c","recipientDeviceId":"b","senderDeviceId":"a"},"header":{"dh":"${ikA}","n":2,"pn":1},"suite":"${SUITE}","v":3}`,
    );
    expect(aadOf({ ...m, handshake: undefined })).toEqual(aadOf(m));
    const hs = {
      v: 3 as const,
      initiatorBoxPk: ikA,
      initiatorEphPk: ikB,
      prekeyId: 1,
      kemCt: "x",
      pskTag: "y",
    };
    expect(new TextDecoder().decode(aadOf({ ...m, handshake: hs }))).toContain(
      `"handshake":{"initiatorBoxPk"`,
    );
  });
});

describe("padding (§7.5)", () => {
  it("bucket edges", () => {
    expect(LIMITS.PADDING_BUCKETS).toEqual([
      64, 128, 256, 512, 1024, 2048, 4096, 8196,
    ]);
    expect(pad(new Uint8Array(60))).toHaveLength(64);
    expect(pad(new Uint8Array(61))).toHaveLength(128);
    expect(pad(new Uint8Array(0))).toHaveLength(64);
    expect(pad(new Uint8Array(8192))).toHaveLength(8196);
    expectCode(() => pad(new Uint8Array(8193)), "E2EE_PLAINTEXT_TOO_LARGE");
    for (const n of [0, 1, 60, 61, 124, 125, 4092, 4093, 8192]) {
      const p = Uint8Array.from({ length: n }, (_, i) => i & 255);
      expect(unpad(pad(p))).toEqual(p);
    }
  });

  it("strict unpad", () => {
    const good = pad(Uint8Array.of(1, 2, 3));
    const nonZero = good.slice();
    nonZero[63] = 1;
    expectCode(() => unpad(nonZero), "E2EE_INVALID_PADDING");
    const tooLong = good.slice();
    tooLong[3] = 61; // 4 + 61 > 64
    expectCode(() => unpad(tooLong), "E2EE_INVALID_PADDING");
    const nonMinimal = new Uint8Array(128);
    nonMinimal[3] = 3; // fits in 64
    expectCode(() => unpad(nonMinimal), "E2EE_INVALID_PADDING");
    expectCode(() => unpad(new Uint8Array(3)), "E2EE_INVALID_PADDING");
    expectCode(() => unpad(new Uint8Array(100)), "E2EE_INVALID_PADDING");
    const huge = new Uint8Array(64);
    huge[0] = 0xff;
    expectCode(() => unpad(huge), "E2EE_INVALID_PADDING");
  });

  it("pad and unpad round-trip any plaintext up to 8,192 bytes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 8192 }), (p) => {
        const padded = pad(p);
        return (
          LIMITS.PADDING_BUCKETS.includes(padded.length as never) &&
          toHex(unpad(padded)) === toHex(p)
        );
      }),
      { numRuns: Math.min(RUNS, 200) },
    );
  });
});
