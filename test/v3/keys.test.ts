// SPEC-2.0 §5.1-§5.2: identities, prekeys and bundles. Ports the 1.x key tests that still apply:
// draw order and sizes, key derivation, strict bundle parsing, parameter order. Ed25519, signed prekeys,
// one-time prekeys and bundle signatures are gone with their features.
import { describe, expect, it } from "vitest";
import { x25519 } from "@noble/curves/ed25519.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { b64uDecode, b64uEncode } from "../../src/codec.js";
import { ops } from "../../src/primitives.js";
import { LIMITS, SUITE } from "../../src/v3/constants.js";
import type { Bundle, Prekey } from "../../src/v3/types.js";
import {
  draws,
  expectCode,
  makeE2ee,
  scriptedE2ee,
  T0,
  testClock,
  toHex,
} from "./helpers.js";

const raw = (s: string) => b64uDecode(s)!;

describe("generateIdentity", () => {
  it("draws one 32-byte seed: boxSk = seed, boxPk = X25519(seed)", () => {
    const { e, tape } = makeE2ee("id");
    const d = e.generateIdentity("dev-1");
    expect(draws(tape)).toEqual(["seed/32"]);
    const seed = tape.at(-1)!.bytes;
    expect(d).toEqual({
      v: 3,
      deviceId: "dev-1",
      boxPk: b64uEncode(x25519.getPublicKey(seed)),
      boxSk: b64uEncode(seed),
    });
  });

  it("rejects a bad deviceId with E2EE_INVALID_INPUT before drawing", () => {
    for (const bad of ["", "a b", "x".repeat(129), 7, null, undefined, "é"]) {
      const { e, tape } = makeE2ee("id-bad");
      expectCode(() => e.generateIdentity(bad as string), "E2EE_INVALID_INPUT");
      expect(draws(tape)).toEqual([]);
    }
    const { e } = makeE2ee("id-max");
    expect(e.generateIdentity("x".repeat(128)).deviceId).toHaveLength(128);
  });
});

describe("generatePrekey", () => {
  it("draws seed 32, kem-seed 64, psk 32 in that order; createdAt = now()", () => {
    const { e, tape } = makeE2ee("pk");
    const p = e.generatePrekey({ conversationId: "conv-1", prekeyId: 7 });
    expect(draws(tape)).toEqual(["seed/32", "kem-seed/64", "psk/32"]);
    const [seed, kem, psk] = tape.slice(-3).map((t) => t.bytes);
    expect(p).toEqual({
      v: 3,
      conversationId: "conv-1",
      prekeyId: 7,
      pk: b64uEncode(x25519.getPublicKey(seed!)),
      sk: b64uEncode(seed!),
      kemSeed: b64uEncode(kem!),
      psk: b64uEncode(psk!),
      createdAt: new Date(T0).toISOString(),
    });
  });

  it("holds no kemEk, and is at most 469 bytes of JSON at the largest conversationId and prekeyId", () => {
    const { e } = makeE2ee("pk-size");
    const p = e.generatePrekey({
      conversationId: "c".repeat(128),
      prekeyId: LIMITS.MAX_INT,
    });
    expect(Object.keys(p)).not.toContain("kemEk");
    expect(JSON.stringify(p).length).toBeLessThanOrEqual(469); // SPEC-2.0 §5.1
  });

  it("prekeyId must be an integer in [1, 2^31−1] → else E2EE_INVALID_INPUT, no draws", () => {
    for (const bad of [0, -1, -0, 1.5, 2 ** 31, NaN, "1", null]) {
      const { e, tape } = makeE2ee("pk-bad");
      expectCode(
        () =>
          e.generatePrekey({
            conversationId: "conv-1",
            prekeyId: bad as number,
          }),
        "E2EE_INVALID_INPUT",
      );
      expect(draws(tape)).toEqual([]);
    }
  });

  it("conversationId is checked first (an opaque id) → else E2EE_INVALID_INPUT, no draws", () => {
    for (const bad of ["", "a b", "x".repeat(129), 1, null, undefined]) {
      const { e, tape } = makeE2ee("pk-bad-conv");
      expectCode(
        () => e.generatePrekey({ conversationId: bad as string, prekeyId: 0 }),
        "E2EE_INVALID_INPUT",
      );
      expect(draws(tape)).toEqual([]);
    }
    for (const bad of [null, 7, "x"]) {
      const { e } = makeE2ee("pk-bad-params");
      expectCode(() => e.generatePrekey(bad as never), "E2EE_INVALID_INPUT");
    }
  });

  it("reads the clock once, before validating prekeyId (SPEC 1.x §4.8)", () => {
    let calls = 0;
    const clock = testClock();
    const { e } = makeE2ee("pk-clock", {
      ...clock,
      now: () => {
        calls++;
        return clock.now();
      },
    });
    e.generatePrekey({ conversationId: "conv-1", prekeyId: 1 });
    expect(calls).toBe(1);
    expectCode(
      () => e.generatePrekey({ conversationId: "conv-1", prekeyId: 0 }),
      "E2EE_INVALID_INPUT",
    );
    expect(calls).toBe(2);
  });

  it("seed equal to psk → E2EE_RNG_UNAVAILABLE", () => {
    const e = scriptedE2ee((n, purpose) =>
      new Uint8Array(n)
        .fill(purpose === "kem-seed" ? 0 : 5)
        .map((x, i) => (purpose === "kem-seed" ? i : x)),
    );
    expectCode(
      () => e.generatePrekey({ conversationId: "conv-1", prekeyId: 1 }),
      "E2EE_RNG_UNAVAILABLE",
    );
  });

  it("equal halves of kemSeed (d = z) → E2EE_RNG_UNAVAILABLE", () => {
    const e = scriptedE2ee((n, purpose) =>
      purpose === "kem-seed"
        ? new Uint8Array(64).map((_, i) => i % 32)
        : new Uint8Array(n).fill(purpose === "seed" ? 1 : 2),
    );
    expectCode(
      () => e.generatePrekey({ conversationId: "conv-1", prekeyId: 1 }),
      "E2EE_RNG_UNAVAILABLE",
    );
  });

  it("distinct draws pass", () => {
    const e = scriptedE2ee((n, purpose) =>
      new Uint8Array(n).map((_, i) => (purpose === "psk" ? 200 : 0) + i),
    );
    expect(
      e.generatePrekey({ conversationId: "conv-1", prekeyId: 1 }).prekeyId,
    ).toBe(1);
  });
});

describe("buildBundle", () => {
  const { e } = makeE2ee("bundle");
  const device = e.generateIdentity("bob");
  const prekey = e.generatePrekey({ conversationId: "conv-1", prekeyId: 42 });

  it("copies the fields and computes kemEk = KeyGen(kemSeed).ek with one ML-KEM keygen", () => {
    const before = { ...ops };
    const b = e.buildBundle({ device, prekey });
    expect(ops.kemKeygen - before.kemKeygen).toBe(1);
    expect(ops.kemEncaps + ops.kemDecaps).toBe(
      before.kemEncaps + before.kemDecaps,
    );
    expect(b).toEqual({
      v: 3,
      suite: SUITE,
      deviceId: "bob",
      boxPk: device.boxPk,
      prekeyId: 42,
      prekeyPk: prekey.pk,
      kemEk: b64uEncode(ml_kem1024.keygen(raw(prekey.kemSeed)).publicKey),
    });
    expect(raw(b.kemEk)).toHaveLength(1568);
  });

  it("returns a struct parseBundle accepts unchanged, as object or JSON text", () => {
    const b = e.buildBundle({ device, prekey });
    expect(e.parseBundle(b)).toEqual(b);
    expect(e.parseBundle(JSON.stringify(b))).toEqual(b);
  });

  it("key-pair structs are state: malformed → E2EE_INVALID_STATE, device checked before prekey", () => {
    const badDevice = { ...device, boxSk: "AAAA" };
    const badPrekey = { ...prekey, kemSeed: prekey.psk };
    expectCode(
      () => e.buildBundle({ device: badDevice, prekey }),
      "E2EE_INVALID_STATE",
    );
    expectCode(
      () => e.buildBundle({ device, prekey: badPrekey }),
      "E2EE_INVALID_STATE",
    );
    expectCode(
      () =>
        e.buildBundle({
          device: { ...device, v: 1 } as never,
          prekey: badPrekey,
        }),
      "E2EE_UNSUPPORTED_VERSION",
    );
    expectCode(
      () => e.buildBundle({ device: { ...device, extra: 1 } as never, prekey }),
      "E2EE_INVALID_STATE",
    );
    expectCode(() => e.buildBundle(null as never), "E2EE_INVALID_STATE");
  });

  it("a throwing getter on the parameters object → E2EE_INVALID_INPUT", () => {
    const params = {
      get device(): never {
        throw new Error("boom");
      },
      prekey,
    };
    expectCode(() => e.buildBundle(params), "E2EE_INVALID_INPUT");
  });
});

describe("parseBundle (strict, wire)", () => {
  const { e } = makeE2ee("parse");
  const good: Bundle = e.buildBundle({
    device: e.generateIdentity("bob"),
    prekey: e.generatePrekey({ conversationId: "conv-1", prekeyId: 1 }),
  });
  const withField = (k: string, v: unknown) => ({ ...good, [k]: v });

  it("rule order: object, v, suite, then fields; key checks last", () => {
    expectCode(() => e.parseBundle([]), "E2EE_INVALID_INPUT");
    expectCode(() => e.parseBundle(new Map()), "E2EE_INVALID_INPUT");
    expectCode(() => e.parseBundle("{"), "E2EE_INVALID_INPUT");
    expectCode(
      () => e.parseBundle(withField("v", 2)),
      "E2EE_UNSUPPORTED_VERSION",
    );
    expectCode(
      () => e.parseBundle(withField("v", undefined)),
      "E2EE_UNSUPPORTED_VERSION",
    );
    expectCode(
      () => e.parseBundle({ ...withField("v", 2), suite: "x", kemEk: "!" }),
      "E2EE_UNSUPPORTED_VERSION",
    );
    expectCode(
      () =>
        e.parseBundle(withField("suite", "x25519-xchacha20poly1305-sha256-v2")),
      "E2EE_UNSUPPORTED_SUITE",
    );
    expectCode(
      () =>
        e.parseBundle(
          withField("suite", "x25519-mlkem768-chacha20poly1305-sha256-v3"),
        ),
      "E2EE_UNSUPPORTED_SUITE",
    );
    expectCode(
      () => e.parseBundle(withField("suite", 3)),
      "E2EE_UNSUPPORTED_SUITE",
    );
    const { suite: _s, ...noSuite } = good;
    expectCode(() => e.parseBundle(noSuite), "E2EE_INVALID_INPUT");
  });

  it("each field: wrong type, length or encoding → E2EE_INVALID_INPUT with details.path", () => {
    const cases: [string, unknown][] = [
      ["deviceId", "a b"],
      ["deviceId", ""],
      ["boxPk", good.boxPk.slice(1)],
      ["boxPk", good.boxPk + "A"],
      // Non-canonical X25519: u = p (bit 255 clear, u >= p).
      [
        "boxPk",
        b64uEncode(Uint8Array.from([0xed, ...new Array(30).fill(0xff), 0x7f])),
      ],
      ["prekeyId", 0],
      ["prekeyId", 2 ** 31],
      ["prekeyId", -0],
      ["prekeyId", "1"],
      ["prekeyPk", good.boxPk.replace(/.$/, "=")],
      ["kemEk", good.kemEk.slice(4)],
      ["kemEk", b64uEncode(new Uint8Array(1184))],
      ["kemEk", good.kemEk + "AA"],
      ["extra", 1],
    ];
    for (const [k, v] of cases) {
      const err = expectCode(
        () => e.parseBundle(withField(k, v)),
        "E2EE_INVALID_INPUT",
      );
      expect(err.details, `${k}=${String(v)}`).toEqual({
        path: k === "extra" ? "" : k,
      });
    }
  });

  it("a kemEk with an unreduced coefficient → E2EE_INVALID_KEY (FIPS 203 §7.2)", () => {
    const ek = raw(good.kemEk);
    ek[0] = 0xff;
    ek[1] = ek[1]! | 0x0f;
    expectCode(
      () => e.parseBundle(withField("kemEk", b64uEncode(ek))),
      "E2EE_INVALID_KEY",
    );
  });

  it("a getter that throws while the bundle is read → E2EE_INVALID_INPUT", () => {
    const b = { ...good };
    Object.defineProperty(b, "kemEk", {
      enumerable: true,
      get() {
        throw new Error("boom");
      },
    });
    expectCode(() => e.parseBundle(b), "E2EE_INVALID_INPUT");
  });
});

describe("Prekey struct (state)", () => {
  const { e } = makeE2ee("prekey-state");
  const device = e.generateIdentity("bob");
  const prekey: Prekey = e.generatePrekey({
    conversationId: "conv-1",
    prekeyId: 3,
  });
  const build = (p: unknown) => e.buildBundle({ device, prekey: p as Prekey });

  it("every malformed field → E2EE_INVALID_STATE", () => {
    const cases: [string, unknown][] = [
      ["prekeyId", 0],
      ["pk", device.boxSk + "A"],
      ["sk", prekey.psk.slice(2)],
      ["kemSeed", prekey.psk],
      ["psk", prekey.kemSeed],
      ["createdAt", "2026-02-30T00:00:00.000Z"],
      ["kemEk", "x"],
    ];
    for (const [k, v] of cases)
      expectCode(() => build({ ...prekey, [k]: v }), "E2EE_INVALID_STATE");
    expectCode(() => build({ ...prekey, v: 2 }), "E2EE_UNSUPPORTED_VERSION");
  });

  it("generated prekeys differ in every secret", () => {
    const a = e.generatePrekey({ conversationId: "conv-1", prekeyId: 4 });
    const b = e.generatePrekey({ conversationId: "conv-1", prekeyId: 5 });
    for (const k of ["sk", "kemSeed", "psk"] as const)
      expect(toHex(raw(a[k]))).not.toBe(toHex(raw(b[k])));
  });
});
