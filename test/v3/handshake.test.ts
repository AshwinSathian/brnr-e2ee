// SPEC-2.0 §6: the hybrid PQXDH handshake. Values are recomputed here from the spec text, not from the
// code under test, and every check of §6.3 and §6.4 is hit in its own order.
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
import {
  hkdfSha256,
  hmacSha256,
  kemDecaps,
  kemKeygen,
  ops,
  sha256,
  x25519Dh,
} from "../../src/primitives.js";
import { SUITE } from "../../src/v3/constants.js";
import type {
  AssociatedData,
  Handshake,
  MessageV3,
  Prekey,
  SessionState,
} from "../../src/v3/types.js";
import {
  draws,
  expectCode,
  makeE2ee,
  RUNS,
  scriptedE2ee,
  T0,
  toHex,
} from "./helpers.js";

const raw = (s: string) => b64uDecode(s)!;
const ZERO32 = new Uint8Array(32);
const conv = "conv-1";

const { e, tape } = makeE2ee("handshake");
const alice = e.generateIdentity("alice");
const bob = e.generateIdentity("bob");
const prekey = e.generatePrekey({ conversationId: conv, prekeyId: 7 });
const bundle = e.buildBundle({ device: bob, prekey });
const { commitment, psk } = e.createInvite({
  conversationId: conv,
  bundle,
  prekey,
});

type S = Record<string, unknown> & {
  role: string;
  founding: Handshake;
  rk: string;
  cks?: string;
  dhs: { pk: string; sk: string };
};
const view = (s: SessionState) => s as unknown as S;

const initiate = (over: Record<string, unknown> = {}) =>
  e.initiateSession({
    conversationId: conv,
    self: alice,
    peerBundle: bundle,
    commitment,
    psk,
    ...over,
  } as never);

const before = tape.length;
const init = initiate();
const initDraws = draws(tape.slice(before));
const hs = view(init).founding;

const adOf = (over: Partial<AssociatedData> = {}): AssociatedData => ({
  conversationId: conv,
  senderDeviceId: "alice",
  recipientDeviceId: "bob",
  ...over,
});

/** A structurally valid founding message (S4's encrypt builds the real ones). */
const message = (
  h: Handshake | null = hs,
  ad: AssociatedData = adOf(),
): MessageV3 => ({
  v: 3,
  suite: SUITE,
  header: { dh: view(init).dhs.pk, pn: 0, n: 0 },
  nonce: b64uEncode(new Uint8Array(12)),
  ciphertext: b64uEncode(new Uint8Array(64 + 16)),
  ad,
  ...(h === null ? {} : { handshake: h }),
});

const lookupOf =
  (p: unknown = prekey) =>
  (id: number) =>
    id === 7 ? (p as Prekey) : undefined;

const accept = (m: unknown, over: Record<string, unknown> = {}) =>
  e.acceptSession({
    conversationId: conv,
    self: bob,
    message: m as MessageV3,
    lookupPrekey: lookupOf(),
    ...over,
  } as never);

/** §6.1 pskTag, from the spec text. */
const specTag = (pskB64: string, c: string, h: Handshake) =>
  hmacSha256(
    hkdfSha256(ZERO32, raw(pskB64), utf8("e2ee/s3/psk-tag"), 32),
    concat(
      lp(utf8(c)),
      raw(h.initiatorBoxPk),
      raw(h.initiatorEphPk),
      u32be(h.prekeyId),
      sha256(raw(h.kemCt)),
    ),
  );

/** §6.2 SK, from the spec text, on the responder's keys. */
function specSk(h: Handshake, c = conv, aId = "alice", bId = "bob") {
  const { ek, dk } = kemKeygen(raw(prekey.kemSeed));
  const ss = kemDecaps(dk, raw(h.kemCt));
  const ikm = concat(
    new Uint8Array(32).fill(0xff),
    x25519Dh(raw(prekey.sk), raw(h.initiatorBoxPk)),
    x25519Dh(raw(bob.boxSk), raw(h.initiatorEphPk)),
    x25519Dh(raw(prekey.sk), raw(h.initiatorEphPk)),
    ss,
    raw(prekey.psk),
  );
  const info = concat(
    utf8("e2ee/s3/x3dh"),
    lp(utf8(c)),
    lp(utf8(aId)),
    raw(h.initiatorBoxPk),
    lp(utf8(bId)),
    raw(bob.boxPk),
    u32be(h.prekeyId),
    raw(prekey.pk),
    sha256(ek),
    sha256(raw(h.kemCt)),
  );
  return hkdfSha256(ZERO32, ikm, info, 32);
}

const kdfRk = (rk: Uint8Array, dh: Uint8Array) => {
  const o = hkdfSha256(rk, dh, utf8("e2ee/s3/rk"), 64);
  return [o.slice(0, 32), o.slice(32)];
};

const kemOps = () => ops.kemKeygen + ops.kemEncaps + ops.kemDecaps;

describe("initiateSession (§6.3)", () => {
  it("draws ek 32, encaps 32, dhs 32, in that order", () => {
    expect(initDraws).toEqual(["ek/32", "encaps/32", "dhs/32"]);
  });

  it("builds the founding handshake per §6.1", () => {
    expect(Object.keys(hs).sort()).toEqual(
      [
        "initiatorBoxPk",
        "initiatorEphPk",
        "kemCt",
        "prekeyId",
        "pskTag",
        "v",
      ].sort(),
    );
    expect(hs.v).toBe(3);
    expect(hs.initiatorBoxPk).toBe(alice.boxPk);
    expect(hs.prekeyId).toBe(7);
    expect(raw(hs.kemCt)).toHaveLength(1568);
    expect(hs.pskTag).toBe(b64uEncode(specTag(psk, conv, hs)));
  });

  it("returns an initiator state per §6.3 step 6 and §7.2", () => {
    const s = view(init);
    expect(s).toMatchObject({
      v: 3,
      suite: SUITE,
      role: "initiator",
      conversationId: conv,
      selfDeviceId: "alice",
      peerDeviceId: "bob",
      selfBoxPk: alice.boxPk,
      peerBoxPk: bob.boxPk,
      pending: { createdAt: new Date(T0).toISOString() },
      dhr: bundle.prekeyPk,
      ns: 0,
      nr: 0,
      pn: 0,
      prevRemoteDh: [],
      skipped: [],
      createdAt: new Date(T0).toISOString(),
    });
    expect(s["responderPrekeyDigest"]).toBe(
      b64uEncode(
        sha256(concat(u32be(7), raw(prekey.pk), sha256(raw(bundle.kemEk)))),
      ),
    );
    expect(s["pendingPrekeyDelete"]).toBeUndefined();
    expect(s["ckr"]).toBeUndefined();
    // (RK, CKs) = KDF_RK(SK, X25519(DHs.sk, SPK_B)).
    const [rk, cks] = kdfRk(
      specSk(hs),
      x25519Dh(raw(s.dhs.sk), raw(prekey.pk)),
    );
    expect(s.rk).toBe(b64uEncode(rk!));
    expect(s.cks).toBe(b64uEncode(cks!));
  });

  it("serializes, and parseState round-trips it", () => {
    const text = e.serializeState(init);
    expect(e.parseState(text)).toEqual(init);
    expect(e.serializeState(e.parseState(text))).toBe(text);
  });

  it("ek equal to dhs → E2EE_RNG_UNAVAILABLE", () => {
    const fixed = (n: number) => new Uint8Array(n).fill(9);
    const s = scriptedE2ee(fixed);
    expectCode(
      () =>
        s.initiateSession({
          conversationId: conv,
          self: alice,
          peerBundle: bundle,
          commitment,
          psk,
        }),
      "E2EE_RNG_UNAVAILABLE",
    );
    // encaps may equal anything: only ek and dhs are compared.
    let i = 0;
    const s2 = scriptedE2ee((n, p) =>
      new Uint8Array(n).fill(p === "encaps" ? 1 : ++i + 1),
    );
    expect(() =>
      s2.initiateSession({
        conversationId: conv,
        self: alice,
        peerBundle: bundle,
        commitment,
        psk,
      }),
    ).not.toThrow();
  });

  it("a bundle that fails the commitment → E2EE_IDENTITY_MISMATCH, before any draw or KEM op", () => {
    const other = e.buildBundle({
      device: bob,
      prekey: e.generatePrekey({ conversationId: conv, prekeyId: 8 }),
    });
    const cases: Record<string, unknown>[] = [
      { peerBundle: other },
      { peerBundle: { ...bundle, deviceId: "bob2" } },
      { peerBundle: { ...bundle, kemEk: other.kemEk } },
      { conversationId: "conv-2" },
      { commitment: b64uEncode(new Uint8Array(32)) },
    ];
    for (const c of cases) {
      const t = tape.length;
      const k = kemOps();
      expectCode(() => initiate(c), "E2EE_IDENTITY_MISMATCH");
      expect(tape.length).toBe(t);
      expect(kemOps()).toBe(k);
    }
  });

  it("parameter checks, in order", () => {
    expectCode(() => initiate({ conversationId: "a b" }), "E2EE_INVALID_INPUT");
    expectCode(
      () => initiate({ conversationId: "a b", self: null }),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () => initiate({ self: { ...alice, boxSk: "x" } }),
      "E2EE_INVALID_STATE",
    );
    expectCode(
      () => initiate({ self: { ...alice, boxSk: "x" }, peerBundle: {} }),
      "E2EE_INVALID_STATE",
    );
    expectCode(
      () => initiate({ peerBundle: { ...bundle, v: 2 } }),
      "E2EE_UNSUPPORTED_VERSION",
    );
    expectCode(
      () => initiate({ peerBundle: { ...bundle, suite: "x" } }),
      "E2EE_UNSUPPORTED_SUITE",
    );
    expectCode(
      () => initiate({ peerBundle: { ...bundle, v: 2 }, psk: "x" }),
      "E2EE_INVALID_INPUT",
    );
    // SPEC 1.x §4.8: plain parameters (commitment, psk) are checked in signature order before step 1
    // parses the wire bundle. A well-formed commitment that doesn't match is IDENTITY_MISMATCH (above).
    for (const bad of ["x", b64uEncode(new Uint8Array(31)), 7, null]) {
      const [t, k] = [tape.length, kemOps()];
      expectCode(() => initiate({ psk: bad }), "E2EE_INVALID_INPUT");
      expectCode(() => initiate({ commitment: bad }), "E2EE_INVALID_INPUT");
      expect([tape.length, kemOps()]).toEqual([t, k]);
    }
    expectCode(
      () => initiate({ commitment: "x", psk: "x", peerBundle: { v: 2 } }),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () => initiate({ self: { ...alice, boxSk: "x" }, commitment: "x" }),
      "E2EE_INVALID_STATE",
    );
    expectCode(() => e.initiateSession(null as never), "E2EE_INVALID_INPUT");
  });

  it("reflection: a device founding with its own bundle → E2EE_INVALID_INPUT", () => {
    expectCode(() => initiate({ self: bob }), "E2EE_INVALID_INPUT");
  });

  it("accepts the bundle as JSON text", () => {
    const { e: e2 } = makeE2ee("handshake-json");
    expect(
      view(
        e2.initiateSession({
          conversationId: conv,
          self: alice,
          peerBundle: JSON.stringify(bundle) as never,
          commitment,
          psk,
        }),
      ).role,
    ).toBe("initiator");
  });
});

describe("acceptSession (§6.4)", () => {
  const cand = view(accept(message()));

  it("both sides derive the same SK, equal to §6.2 from the spec text", () => {
    expect(cand.rk).toBe(b64uEncode(specSk(hs)));
    // The initiator's first chain is KDF_RK(SK, X25519(DHs_A, SPK_B)); the responder reaches it
    // from its side with X25519(SPK_B.sk, DHs_A.pk).
    const [rk, cks] = kdfRk(
      raw(cand.rk),
      x25519Dh(raw(prekey.sk), raw(view(init).dhs.pk)),
    );
    expect(b64uEncode(rk!)).toBe(view(init).rk);
    expect(b64uEncode(cks!)).toBe(view(init).cks);
  });

  it("returns a candidate per §6.4 step 7", () => {
    expect(cand).toMatchObject({
      v: 3,
      suite: SUITE,
      role: "responder",
      conversationId: conv,
      selfDeviceId: "bob",
      peerDeviceId: "alice",
      selfBoxPk: bob.boxPk,
      peerBoxPk: alice.boxPk,
      founding: hs,
      pendingPrekeyDelete: 7,
      responderPrekeyDigest: view(init)["responderPrekeyDigest"],
      dhs: { pk: prekey.pk, sk: prekey.sk },
      ns: 0,
      nr: 0,
      pn: 0,
      prevRemoteDh: [],
      skipped: [],
      createdAt: new Date(T0).toISOString(),
    });
    for (const k of ["dhr", "cks", "ckr", "pending"])
      expect(cand[k], k).toBeUndefined();
  });

  it("a candidate refuses serializeState → E2EE_INVALID_STATE", () => {
    expectCode(() => e.serializeState(cand as never), "E2EE_INVALID_STATE");
    expectCode(() => e.parseState(JSON.stringify(cand)), "E2EE_INVALID_STATE");
  });

  it("draws nothing and runs one keygen and one decaps", () => {
    const t = tape.length;
    const [g, d, n] = [ops.kemKeygen, ops.kemDecaps, ops.kemEncaps];
    accept(message());
    expect(tape.length).toBe(t);
    expect([ops.kemKeygen - g, ops.kemDecaps - d, ops.kemEncaps - n]).toEqual([
      1, 1, 0,
    ]);
  });

  it("does not mutate its inputs, and is deterministic", () => {
    const m = message();
    const snap = JSON.stringify(m);
    const a = accept(m);
    expect(JSON.stringify(m)).toBe(snap);
    expect(accept(m)).toEqual(a);
  });

  it("calls lookupPrekey once, with the handshake's prekeyId", () => {
    const calls: unknown[] = [];
    accept(message(), {
      lookupPrekey: (id: unknown) => {
        calls.push(id);
        return prekey;
      },
    });
    expect(calls).toEqual([7]);
  });

  it("accepts the message as JSON text", () => {
    expect(view(accept(JSON.stringify(message()))).rk).toBe(cand.rk);
  });

  describe("check order", () => {
    const noHs = message(null);
    const badAd = message(hs, adOf({ conversationId: "conv-2" }));
    const reflect = { ...hs, initiatorBoxPk: bob.boxPk };
    const unknown = { ...hs, prekeyId: 8 };
    const badTag = { ...hs, pskTag: b64uEncode(new Uint8Array(32)) };

    it("1. strict parse, then handshake required", () => {
      expectCode(() => accept(noHs), "E2EE_HANDSHAKE_REQUIRED");
      expectCode(
        () => accept({ ...noHs, ad: adOf({ conversationId: "conv-2" }) }),
        "E2EE_HANDSHAKE_REQUIRED",
      );
      expectCode(() => accept({ ...message(), x: 1 }), "E2EE_INVALID_INPUT");
      expectCode(
        () => accept({ ...message(), v: 2 }),
        "E2EE_UNSUPPORTED_VERSION",
      );
      expectCode(
        () => accept(message({ ...hs, v: 2 } as never)),
        "E2EE_UNSUPPORTED_VERSION",
      );
      expectCode(
        () => accept({ ...message(), suite: "x" }),
        "E2EE_UNSUPPORTED_SUITE",
      );
      expectCode(
        () =>
          accept(message({ ...hs, kemCt: b64uEncode(new Uint8Array(1567)) })),
        "E2EE_INVALID_INPUT",
      );
      expectCode(
        () => accept(message(hs, { ...adOf(), x: "y" } as never)),
        "E2EE_INVALID_INPUT",
      );
      expectCode(
        () => accept({ ...message(), nonce: b64uEncode(new Uint8Array(24)) }),
        "E2EE_INVALID_INPUT",
      );
      expectCode(
        () =>
          accept({
            ...message(),
            ciphertext: b64uEncode(new Uint8Array(65 + 16)),
          }),
        "E2EE_INVALID_INPUT",
      );
      expectCode(() => accept("{"), "E2EE_INVALID_INPUT");
    });

    it("2. AD: conversation and recipient", () => {
      expectCode(() => accept(badAd), "E2EE_AD_MISMATCH");
      expectCode(
        () => accept(message(hs, adOf({ recipientDeviceId: "carol" }))),
        "E2EE_AD_MISMATCH",
      );
      expectCode(
        () => accept(message(reflect, adOf({ conversationId: "conv-2" }))),
        "E2EE_AD_MISMATCH",
      );
    });

    it("3. reflection", () => {
      expectCode(() => accept(message(reflect)), "E2EE_INVALID_INPUT");
      expectCode(
        () => accept(message({ ...reflect, prekeyId: 8 })),
        "E2EE_INVALID_INPUT",
      );
    });

    it("4. lookupPrekey: nothing → PREKEY_UNKNOWN; a mismatched record → INVALID_STATE", () => {
      expectCode(() => accept(message(unknown)), "E2EE_PREKEY_UNKNOWN");
      expectCode(
        () => accept(message({ ...unknown, pskTag: badTag.pskTag })),
        "E2EE_PREKEY_UNKNOWN",
      );
      expectCode(
        () => accept(message(), { lookupPrekey: () => null }),
        "E2EE_PREKEY_UNKNOWN",
      );
      const other = e.generatePrekey({ conversationId: conv, prekeyId: 8 });
      for (const p of [
        other,
        { ...prekey, prekeyId: 8 },
        { ...prekey, pk: other.pk },
        { ...prekey, sk: other.sk },
        { ...prekey, psk: "x" },
        42,
      ])
        expectCode(
          () => accept(message(), { lookupPrekey: () => p }),
          "E2EE_INVALID_STATE",
        );
      // SPEC 1.x §4.7 rule order: a record without v fails the version rule first.
      expectCode(
        () => accept(message(), { lookupPrekey: () => ({}) }),
        "E2EE_UNSUPPORTED_VERSION",
      );
      expectCode(
        () => accept(message(), { lookupPrekey: "nope" }),
        "E2EE_INVALID_INPUT",
      );
    });

    it("5. pskTag → E2EE_DECRYPT_FAILED with zero ML-KEM operations", () => {
      const forged: Handshake[] = [
        badTag,
        { ...hs, initiatorEphPk: bob.boxPk },
        { ...hs, kemCt: view(initiate()).founding.kemCt },
      ];
      for (const h of forged) {
        const k = kemOps();
        expectCode(() => accept(message(h)), "E2EE_DECRYPT_FAILED");
        expect(kemOps()).toBe(k);
      }
      // A prekey with the right keys and the wrong psk: the founding message isn't from an invite holder.
      const k = kemOps();
      expectCode(
        () =>
          accept(message(), {
            lookupPrekey: () => ({
              ...prekey,
              psk: b64uEncode(new Uint8Array(32).fill(1)),
            }),
          }),
        "E2EE_DECRYPT_FAILED",
      );
      expect(kemOps()).toBe(k);
    });

    it("6. a wrong kemCt under a valid tag: implicit rejection, a candidate with a key nobody shares", () => {
      // An invite holder can forge this. ML-KEM must not report it (SPEC-2.0 §3); the first decrypt fails.
      const ct = raw(hs.kemCt);
      ct[100]! ^= 1;
      const body = { ...hs, kemCt: b64uEncode(ct) };
      const h2 = { ...body, pskTag: b64uEncode(specTag(psk, conv, body)) };
      const [g, d] = [ops.kemKeygen, ops.kemDecaps];
      const c2 = view(accept(message(h2)));
      expect([ops.kemKeygen - g, ops.kemDecaps - d]).toEqual([1, 1]);
      expect(c2.rk).toBe(b64uEncode(specSk(h2)));
      const [, cks] = kdfRk(
        raw(c2.rk),
        x25519Dh(raw(prekey.sk), raw(view(init).dhs.pk)),
      );
      expect(b64uEncode(cks!)).not.toBe(view(init).cks);
    });

    it("5. any bit flip in kemCt or pskTag fails at the tag, before ML-KEM", () => {
      fc.assert(
        fc.property(
          fc.constantFrom("kemCt", "pskTag", "initiatorEphPk"),
          fc.nat(),
          (field, at) => {
            const b = raw(hs[field]);
            const bit = at % (b.length * 8);
            b[bit >> 3]! ^= 1 << (bit & 7);
            const k = kemOps();
            let code = "ok";
            try {
              accept(message({ ...hs, [field]: b64uEncode(b) }));
            } catch (err) {
              code = (err as { code: string }).code;
            }
            // initiatorEphPk can flip into a non-canonical key, which the parser rejects.
            const allowed =
              field === "initiatorEphPk"
                ? ["E2EE_DECRYPT_FAILED", "E2EE_INVALID_INPUT"]
                : ["E2EE_DECRYPT_FAILED"];
            return allowed.includes(code) && kemOps() === k;
          },
        ),
        { numRuns: Math.min(RUNS, 200) },
      );
    });
  });

  it("parameter checks", () => {
    expectCode(() => e.acceptSession(null as never), "E2EE_INVALID_INPUT");
    expectCode(
      () => accept(message(), { conversationId: "a b" }),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () => accept(message(), { self: { ...bob, boxSk: "x" } }),
      "E2EE_INVALID_STATE",
    );
  });
});

describe("one founding per conversation", () => {
  it("two initiations to the same bundle give different handshakes", () => {
    const a = view(initiate()).founding;
    const b = view(initiate()).founding;
    expect(toHex(raw(a.kemCt))).not.toBe(toHex(raw(b.kemCt)));
    expect(a.initiatorEphPk).not.toBe(b.initiatorEphPk);
  });
});

describe("acceptSession on hostile input", () => {
  const ALLOWED = new Set([
    "E2EE_INVALID_INPUT",
    "E2EE_UNSUPPORTED_VERSION",
    "E2EE_UNSUPPORTED_SUITE",
    "E2EE_HANDSHAKE_REQUIRED",
    "E2EE_AD_MISMATCH",
    "E2EE_PREKEY_UNKNOWN",
    "E2EE_DECRYPT_FAILED",
  ]);
  const codeOf = (m: unknown): string => {
    try {
      accept(m);
      return "ok";
    } catch (err) {
      if (!(err instanceof Error) || !("code" in err)) throw err;
      return (err as { code: string }).code;
    }
  };

  it("arbitrary values, or one handshake field replaced, only yield allowed codes", () => {
    fc.assert(
      fc.property(fc.anything(), (x) => ALLOWED.has(codeOf(x))),
      { numRuns: RUNS },
    );
    fc.assert(
      fc.property(
        fc.constantFrom(...Object.keys(hs)),
        fc.anything(),
        (k, v) => {
          const r = codeOf(message({ ...hs, [k]: v } as Handshake));
          return r === "ok" || ALLOWED.has(r);
        },
      ),
      { numRuns: RUNS },
    );
  });
});
