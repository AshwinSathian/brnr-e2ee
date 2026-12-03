// SPEC-2.0 §7.6-§7.7, §8, §9.3-§9.4: encrypt and decrypt on the single v3 session.
import { describe, expect, it } from "vitest";
import { b64uDecode, b64uEncode, concat, utf8 } from "../../src/codec.js";
import { jcs } from "../../src/jcs.js";
import {
  chachaOpen,
  chachaSeal,
  hkdfSha256,
  hmacSha256,
  sha256,
  x25519PublicKey,
} from "../../src/primitives.js";
import { pad } from "../../src/ratchet.js";
import { restampAndPrune } from "../../src/v3/state.js";
import { LIMITS, SUITE } from "../../src/v3/constants.js";
import type { MessageV3, SessionState } from "../../src/v3/types.js";
import {
  adOf,
  draws,
  expectCode,
  found,
  pair,
  party,
  receive,
  send,
  testClock,
  type Party,
} from "./helpers.js";

const raw = (s: string) => b64uDecode(s)!;
const ZERO32 = new Uint8Array(32);
const T_STAMP = "2026-06-01T00:00:00.000Z";
type S = Record<string, unknown> & {
  role: string;
  rk: string;
  cks?: string;
  ckr?: string;
  dhs: { pk: string; sk: string };
  dhr?: string;
  ns: number;
  nr: number;
  pn: number;
  skipped: { dh: string; keys: [number, string, string][] }[];
  prevRemoteDh: string[];
  pending?: { createdAt: string };
  pendingPrekeyDelete?: number;
};
const view = (s: SessionState | null) => s as unknown as S;
const text = (b: Uint8Array) => new TextDecoder().decode(b);

/** Decrypt without committing: the receiver's state stays as it was. */
const peek = (to: Party, from: Party, m: unknown, st = to.state) =>
  to.e.decrypt({
    state: st as SessionState,
    message: m as MessageV3,
    expectedAd: adOf(from, to),
  });

/** Asserts `f` throws `code` and leaves the receiver's state exactly as it was. */
function refuses(to: Party, f: () => unknown, code: string) {
  const before = JSON.stringify(to.state);
  expectCode(f, code as never);
  expect(JSON.stringify(to.state)).toBe(before);
}

/** mk' and aad from the spec text (§7.3), for the sender's current chain key `ck`. */
function specSeal(
  sender: { role: string },
  ikA: string,
  ikB: string,
  ck: string,
  m: MessageV3,
) {
  const mk = hmacSha256(raw(ck), Uint8Array.of(1));
  const adHash = sha256(concat(jcs(m.ad), raw(ikA), raw(ikB)));
  const key = hkdfSha256(ZERO32, mk, concat(utf8("e2ee/s3/mk"), adHash), 32);
  const aad = jcs({
    v: m.v,
    suite: m.suite,
    ad: m.ad,
    header: m.header,
    ...(m.handshake ? { handshake: m.handshake } : {}),
  });
  void sender;
  return { key, aad };
}

describe("encrypt (§7.6)", () => {
  it("the first message: §7.3 key, aad and padding, recomputed from the spec text", () => {
    const a = party("enc-a");
    const b = party("enc-b");
    found(a, b);
    const s0 = view(a.state);
    const t = a.tape.length;
    const m = send(a, b, "hello");
    expect(draws(a.tape.slice(t))).toEqual(["nonce/12"]);
    expect(raw(m.nonce)).toEqual(a.tape.at(-1)!.bytes);
    expect(m).toMatchObject({
      v: 3,
      suite: SUITE,
      header: { dh: s0.dhs.pk, pn: 0, n: 0 },
      ad: adOf(a, b),
      handshake: s0["founding"],
    });
    const { key, aad } = specSeal(
      s0,
      a.device.boxPk,
      b.device.boxPk,
      s0.cks!,
      m,
    );
    expect(chachaOpen(key, raw(m.nonce), raw(m.ciphertext), aad)).toEqual(
      pad(utf8("hello")),
    );
    expect(view(a.state).cks).toBe(
      b64uEncode(hmacSha256(raw(s0.cks!), Uint8Array.of(2))),
    );
    expect(view(a.state).ns).toBe(1);
  });

  it("attaches the founding handshake only while pending", () => {
    const { a, b } = pair("pending");
    expect(view(a.state).pending).toBeUndefined();
    expect(send(a, b, "x").handshake).toBeUndefined();
    expect(send(b, a, "y").handshake).toBeUndefined();
  });

  it("a fresh nonce per message, never derived from the key", () => {
    const { a, b } = pair("nonce");
    const n1 = send(a, b, "x").nonce;
    const n2 = send(a, b, "x").nonce;
    expect(n1).not.toBe(n2);
  });

  it("does not mutate its inputs and copies the plaintext", () => {
    const { a, b } = pair("enc-in");
    const st = a.state!;
    const snap = JSON.stringify(st);
    const pt = utf8("abc");
    const r = a.e.encrypt({ state: st, plaintext: pt, ad: adOf(a, b) });
    pt[0] = 0x7a;
    expect(JSON.stringify(st)).toBe(snap);
    a.state = r.state;
    expect(receive(b, a, r.message)).toBe("abc");
  });

  it("ad must be exactly the state's → E2EE_AD_MISMATCH", () => {
    const { a, b } = pair("enc-ad");
    const ad = adOf(a, b);
    for (const bad of [
      { ...ad, conversationId: "conv-2" },
      { ...ad, senderDeviceId: "x" },
      { ...ad, recipientDeviceId: "x" },
      { ...ad, extra: 1 },
      adOf(b, a),
      null,
    ])
      expectCode(
        () =>
          a.e.encrypt({
            state: a.state!,
            plaintext: utf8("x"),
            ad: bad as never,
          }),
        "E2EE_AD_MISMATCH",
      );
  });

  it("plaintext limits and type", () => {
    const { a, b } = pair("enc-pt");
    const enc = (pt: unknown) =>
      a.e.encrypt({ state: a.state!, plaintext: pt as never, ad: adOf(a, b) });
    expect(raw(enc(new Uint8Array(8192)).message.ciphertext)).toHaveLength(
      8196 + 16,
    );
    expectCode(() => enc(new Uint8Array(8193)), "E2EE_PLAINTEXT_TOO_LARGE");
    for (const bad of ["x", [1], null, new Uint16Array(2)])
      expectCode(() => enc(bad), "E2EE_INVALID_INPUT");
  });

  it("a candidate cannot encrypt; Ns at 2^31−1 → E2EE_INVALID_STATE", () => {
    const a = party("cand-a");
    const b = party("cand-b");
    found(a, b);
    const m = send(a, b, "f");
    const cand = b.e.acceptSession({
      conversationId: m.ad.conversationId,
      self: b.device,
      message: m,
      lookupPrekey: (id) => b.prekeys.get(id),
    });
    expectCode(
      () => b.e.encrypt({ state: cand, plaintext: utf8("x"), ad: adOf(b, a) }),
      "E2EE_INVALID_STATE",
    );
    const full = { ...view(a.state), ns: LIMITS.MAX_INT };
    expectCode(
      () =>
        a.e.encrypt({
          state: full as never,
          plaintext: utf8("x"),
          ad: adOf(a, b),
        }),
      "E2EE_INVALID_STATE",
    );
  });
});

describe("decrypt (§7.7)", () => {
  it("both directions, many messages, out of order and across ratchet steps", () => {
    const { a, b } = pair("dec");
    const ms = Array.from({ length: 5 }, (_, i) => send(a, b, `a${i}`));
    expect(receive(b, a, ms[3]!)).toBe("a3");
    expect(receive(b, a, ms[0]!)).toBe("a0");
    const r = send(b, a, "b0");
    expect(receive(a, b, r)).toBe("b0");
    // Previous-chain messages still decrypt after the DH ratchet (via pn and skipped keys).
    expect(receive(b, a, ms[4]!)).toBe("a4");
    expect(receive(b, a, ms[1]!)).toBe("a1");
    expect(receive(b, a, ms[2]!)).toBe("a2");
    expect(view(b.state).skipped).toEqual([]);
  });

  it("returns the message key mk' (§7.7 step 6)", () => {
    const a = party("mk-a");
    const b = party("mk-b");
    found(a, b);
    const s0 = view(a.state);
    const m = send(a, b, "x");
    const cand = b.e.acceptSession({
      conversationId: m.ad.conversationId,
      self: b.device,
      message: m,
      lookupPrekey: (id) => b.prekeys.get(id),
    });
    const r = b.e.decrypt({ state: cand, message: m, expectedAd: adOf(a, b) });
    expect(r.messageKey).toEqual(
      specSeal(s0, a.device.boxPk, b.device.boxPk, s0.cks!, m).key,
    );
    expect(Object.keys(r).sort()).toEqual(["messageKey", "plaintext", "state"]);
  });

  it("the responder's first decrypt replaces the prekey key pair and confirms the candidate", () => {
    const a = party("resp-a");
    const b = party("resp-b");
    found(a, b);
    const m = send(a, b, "x");
    receive(b, a, m);
    const s = view(b.state);
    expect(s.dhs.sk).not.toBe(b.prekeys.get(1)!.sk);
    expect(s.pendingPrekeyDelete).toBe(1);
    expect(s.dhr).toBe(m.header.dh);
    expect(() => b.e.serializeState(b.state!)).not.toThrow();
    // The initiator stays pending until it hears back.
    expect(view(a.state).pending).toBeDefined();
    receive(a, b, send(b, a, "y"));
    expect(view(a.state).pending).toBeUndefined();
  });

  it("a resent founding message (same handshake, next n) is accepted; its replay is a duplicate", () => {
    const a = party("resend-a");
    const b = party("resend-b");
    found(a, b);
    const m0 = send(a, b, "lost");
    const m1 = send(a, b, "second");
    expect(m1.handshake).toEqual(m0.handshake);
    expect(receive(b, a, m1)).toBe("second");
    expect(receive(b, a, m0)).toBe("lost");
    refuses(b, () => peek(b, a, m1), "E2EE_DUPLICATE_MESSAGE");
    refuses(b, () => peek(b, a, m0), "E2EE_DUPLICATE_MESSAGE");
  });

  it("a different founding handshake on a responder → E2EE_SESSION_EXISTS", () => {
    const { a, b } = pair("exists");
    const a2 = party("exists-a2");
    a2.device = a.device;
    found(a2, b, 2);
    const m = send(a2, b, "again");
    refuses(b, () => peek(b, a, m), "E2EE_SESSION_EXISTS");
  });

  it("a handshake sent to an initiator → E2EE_INVALID_INPUT", () => {
    const { a, b } = pair("to-init");
    const m = send(b, a, "x");
    const founding = view(a.state)["founding"];
    refuses(
      a,
      () => peek(a, b, { ...m, handshake: founding }),
      "E2EE_INVALID_INPUT",
    );
  });

  it("replays → E2EE_DUPLICATE_MESSAGE, state unchanged", () => {
    const { a, b } = pair("replay");
    const m = send(a, b, "x");
    receive(b, a, m);
    refuses(b, () => peek(b, a, m), "E2EE_DUPLICATE_MESSAGE");
    // An old ratchet key (in prevRemoteDh) is refused even for an unseen n.
    receive(a, b, send(b, a, "y"));
    receive(b, a, send(a, b, "z"));
    const old = { ...m, header: { ...m.header, n: m.header.n + 5 } };
    refuses(b, () => peek(b, a, old), "E2EE_DUPLICATE_MESSAGE");
  });

  it("prevRemoteDh keeps at most 64 keys", () => {
    const { a, b } = pair("prev");
    for (let i = 0; i < 70; i++) {
      receive(b, a, send(a, b, "x"));
      receive(a, b, send(b, a, "y"));
    }
    expect(view(a.state).prevRemoteDh).toHaveLength(64);
    expect(view(b.state).prevRemoteDh).toHaveLength(64);
  });

  it("skip limits: a gap of MAX_SKIP decrypts, MAX_SKIP + 1 → E2EE_SKIP_TOO_LARGE", () => {
    const { a, b } = pair("skip");
    for (let i = 0; i < LIMITS.MAX_SKIP; i++) send(a, b, "dropped");
    const ok = send(a, b, "ok");
    const { a: c, b: d } = pair("skip2");
    for (let i = 0; i < LIMITS.MAX_SKIP + 1; i++) send(c, d, "dropped");
    const tooFar = send(c, d, "far");
    refuses(d, () => peek(d, c, tooFar), "E2EE_SKIP_TOO_LARGE");
    expect(receive(b, a, ok)).toBe("ok");
    expect(view(b.state).skipped[0]!.keys).toHaveLength(LIMITS.MAX_SKIP);
  });

  it("a pn gap over MAX_SKIP abandons the rest of the old chain and heals at the new one (decision review 2026-12-04)", () => {
    const { a, b } = pair("pn");
    receive(b, a, send(a, b, "seen")); // B ratchets onto A's chain, nr = 1
    const lost: MessageV3[] = [];
    for (let i = 0; i < LIMITS.MAX_SKIP + 1; i++) lost.push(send(a, b, "lost"));
    // The same chain stays unreadable: A's next message on it is too far.
    refuses(b, () => peek(b, a, send(a, b, "far")), "E2EE_SKIP_TOO_LARGE");
    receive(a, b, send(b, a, "turn")); // A ratchets; pn = 1,003
    const m = send(a, b, "next");
    expect(m.header.pn).toBe(LIMITS.MAX_SKIP + 3);
    const before = view(b.state).skipped.length;
    expect(receive(b, a, m)).toBe("next");
    // No key of the abandoned chain was derived or stored, and a late copy is refused.
    expect(view(b.state).skipped.length).toBe(before);
    refuses(b, () => peek(b, a, lost[5]), "E2EE_DUPLICATE_MESSAGE");
    expect(receive(a, b, send(b, a, "both ways"))).toBe("both ways");
  });

  it("a pn gap of exactly MAX_SKIP stores the old chain's keys", () => {
    const { a, b } = pair("pn-edge");
    receive(b, a, send(a, b, "seen")); // nr = 1
    const lost: MessageV3[] = [];
    for (let i = 0; i < LIMITS.MAX_SKIP; i++) lost.push(send(a, b, "lost"));
    receive(a, b, send(b, a, "turn"));
    const m = send(a, b, "next");
    expect(m.header.pn - 1).toBe(LIMITS.MAX_SKIP);
    expect(receive(b, a, m)).toBe("next");
    expect(receive(b, a, lost[0]!)).toBe("lost");
  });

  it("a forged {dh: SPK_B} before the first reply → E2EE_DECRYPT_FAILED (DR step 5.0)", () => {
    const a = party("spk-a");
    const b = party("spk-b");
    found(a, b);
    const m = send(a, b, "x");
    receive(b, a, m);
    const r = send(b, a, "y");
    const forged = {
      ...r,
      header: { ...r.header, dh: view(a.state).dhr! },
    };
    refuses(a, () => peek(a, b, forged), "E2EE_DECRYPT_FAILED");
  });

  it("AD checks: message vs expectedAd vs state → E2EE_AD_MISMATCH", () => {
    const { a, b } = pair("dec-ad");
    const m = send(a, b, "x");
    const dec = (msg: unknown, exp: unknown) => () =>
      b.e.decrypt({
        state: b.state!,
        message: msg as MessageV3,
        expectedAd: exp as never,
      });
    const ad = adOf(a, b);
    for (const exp of [
      { ...ad, conversationId: "conv-2" },
      { ...ad, senderDeviceId: "x" },
      { ...ad, recipientDeviceId: "x" },
      { ...ad, extra: 1 },
      null,
    ]) {
      refuses(b, dec(m, exp), "E2EE_AD_MISMATCH");
      refuses(
        b,
        dec({ ...m, ad: exp }, exp),
        exp === null || "extra" in exp
          ? "E2EE_INVALID_INPUT"
          : "E2EE_AD_MISMATCH",
      );
    }
  });

  it("tampering with header, nonce, ciphertext or ad fails the AEAD; state unchanged", () => {
    const { a, b } = pair("tamper");
    const m = send(a, b, "x");
    const ct = raw(m.ciphertext);
    ct[0]! ^= 1;
    const nonce = raw(m.nonce);
    nonce[0]! ^= 1;
    for (const t of [
      { ...m, ciphertext: b64uEncode(ct) },
      { ...m, nonce: b64uEncode(nonce) },
      { ...m, header: { ...m.header, pn: m.header.pn + 1 } },
      { ...m, header: { ...m.header, n: m.header.n + 1 } },
    ])
      refuses(b, () => peek(b, a, t), "E2EE_DECRYPT_FAILED");
  });

  it("a candidate from a wrong kemCt (valid tag) fails its first decrypt with E2EE_DECRYPT_FAILED", () => {
    // S3 risk: the forged kemCt is not reported by ML-KEM; the AEAD under the wrong key is.
    const a = party("kem-a");
    const b = party("kem-b");
    found(a, b);
    const m = send(a, b, "x");
    const cand = view(
      b.e.acceptSession({
        conversationId: m.ad.conversationId,
        self: b.device,
        message: m,
        lookupPrekey: (id) => b.prekeys.get(id),
      }),
    );
    const bent = { ...cand, rk: b64uEncode(new Uint8Array(32).fill(3)) };
    const snap = JSON.stringify(bent);
    expectCode(() => peek(b, a, m, bent as never), "E2EE_DECRYPT_FAILED");
    expect(JSON.stringify(bent)).toBe(snap);
  });

  it("valid AEAD over bad padding → E2EE_INVALID_PADDING", () => {
    const a = party("pad-a");
    const b = party("pad-b");
    found(a, b);
    const s0 = view(a.state);
    const m = send(a, b, "x");
    const { key, aad } = specSeal(
      s0,
      a.device.boxPk,
      b.device.boxPk,
      s0.cks!,
      m,
    );
    const bad = pad(utf8("x"));
    bad[63] = 1;
    const forged = {
      ...m,
      ciphertext: b64uEncode(chachaSeal(key, raw(m.nonce), bad, aad)),
    };
    refuses(b, () => receive(b, a, forged), "E2EE_INVALID_PADDING");
  });

  it("decrypt draws one dhs per DH ratchet and nothing else", () => {
    const { a, b } = pair("draws");
    const [m1, m2] = [send(a, b, "new chain"), send(a, b, "same chain")];
    let t = b.tape.length;
    receive(b, a, m1);
    expect(draws(b.tape.slice(t))).toEqual(["dhs/32"]);
    t = b.tape.length;
    receive(b, a, m2);
    expect(draws(b.tape.slice(t))).toEqual([]);
  });
});

describe("edges ported from 1.x (bounds, edges)", () => {
  it("F2: a 16 MB ciphertext is refused by the string-length rule before decoding", () => {
    const { a, b } = pair("big");
    const m = send(a, b, "x");
    const t = performance.now();
    refuses(
      b,
      () => peek(b, a, { ...m, ciphertext: "A".repeat(16 * 2 ** 20) }),
      "E2EE_INVALID_INPUT",
    );
    expect(performance.now() - t).toBeLessThan(1000);
  });

  it("encrypt checks plaintext size before AD", () => {
    const { a } = pair("order");
    expectCode(
      () =>
        a.e.encrypt({
          state: a.state!,
          plaintext: new Uint8Array(8193),
          ad: null as never,
        }),
      "E2EE_PLAINTEXT_TOO_LARGE",
    );
  });

  it("an AD whose sender differs from the state's peer is AD_MISMATCH even when expectedAd agrees", () => {
    const { a, b } = pair("sender");
    const m = send(a, b, "x");
    const ad = { ...m.ad, senderDeviceId: "mallory" };
    refuses(
      b,
      () =>
        b.e.decrypt({ state: b.state!, message: { ...m, ad }, expectedAd: ad }),
      "E2EE_AD_MISMATCH",
    );
  });

  it("decrypt refuses a responder missing only ckr (not a candidate)", () => {
    const { a, b } = pair("only-ckr");
    const m = send(a, b, "x");
    const { ckr: _ckr, ...bent } = view(b.state);
    const snap = JSON.stringify(bent);
    expectCode(() => peek(b, a, m, bent as never), "E2EE_INVALID_STATE");
    expect(JSON.stringify(bent)).toBe(snap);
  });

  it("the largest message (8,192-byte plaintext with the handshake) fits MAX_WIRE_BYTES", () => {
    const a = party("wire-a");
    const b = party("wire-b");
    found(a, b);
    const r = a.e.encrypt({
      state: a.state!,
      plaintext: new Uint8Array(8192),
      ad: adOf(a, b),
    });
    const size = a.e.canonicalJson(r.message).length;
    expect(size).toBeLessThan(LIMITS.MAX_WIRE_BYTES);
    expect(LIMITS.MAX_WIRE_BYTES).toBe(16384);
  });
});

describe("state upkeep (§9.3) and inspectSession (§9.4)", () => {
  it("skipped keys expire after SKIPPED_KEY_TTL_MS", () => {
    const clock = testClock();
    const { a, b } = pair("ttl", clock);
    send(a, b, "dropped");
    receive(b, a, send(a, b, "later"));
    expect(view(b.state).skipped[0]!.keys).toHaveLength(1);
    clock.advance(LIMITS.SKIPPED_KEY_TTL_MS);
    receive(b, a, send(a, b, "at ttl"));
    expect(view(b.state).skipped).toHaveLength(1);
    clock.advance(1);
    receive(b, a, send(a, b, "past ttl"));
    expect(view(b.state).skipped).toEqual([]);
  });

  it("at most MAX_SKIPPED_KEYS, oldest dropped first", () => {
    const clock = testClock();
    const { a, b } = pair("cap", clock);
    const roundDh: string[] = [];
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < LIMITS.MAX_SKIP; i++) send(a, b, "dropped");
      receive(b, a, send(a, b, "x"));
      roundDh.push(view(b.state).dhr!);
      clock.advance(1000);
      receive(a, b, send(b, a, "turn"));
    }
    const s = view(b.state);
    const total = s.skipped.reduce((n, g) => n + g.keys.length, 0);
    expect(total).toBe(LIMITS.MAX_SKIPPED_KEYS);
    // The first round's keys (oldest) are gone; rounds 2 and 3 are whole.
    expect(s.skipped.map((g) => g.dh).sort()).toEqual(
      [roundDh[1], roundDh[2]].sort(),
    );
  });

  it("over the cap with equal stamps, the lowest (dh, n) keys go first", () => {
    const now = { ms: Date.parse(T_STAMP), iso: T_STAMP };
    const [lo, hi] = [
      b64uEncode(new Uint8Array(32).fill(1)),
      b64uEncode(new Uint8Array(32).fill(2)),
    ];
    const keys = (from: number, count: number) =>
      Array.from({ length: count }, (_, i): [number, string, string] => [
        from + i,
        b64uEncode(new Uint8Array(32)),
        T_STAMP,
      ]);
    const st = {
      skipped: [
        { dh: lo, keys: keys(0, 1001) },
        { dh: hi, keys: keys(0, 1001) },
      ],
    };
    restampAndPrune(st as never, now);
    expect(st.skipped[0]!.keys.map((k) => k[0])).toEqual(
      Array.from({ length: 999 }, (_, i) => i + 2),
    );
    expect(st.skipped[1]!.keys).toHaveLength(1001);
  });

  it("future stamps are re-stamped to now", () => {
    const clock = testClock();
    const far = new Date(
      clock.now().getTime() + LIMITS.FUTURE_STAMP_TOLERANCE_MS + 1,
    ).toISOString();
    const ok = new Date(
      clock.now().getTime() + LIMITS.FUTURE_STAMP_TOLERANCE_MS,
    ).toISOString();
    const nowIso = clock.now().toISOString();
    // createdAt, pending.createdAt and a skipped key's stamp, on an initiator still pending.
    const p = party("restamp-p", clock);
    const q = party("restamp-q", clock);
    found(p, q);
    const dh = b64uEncode(x25519PublicKey(new Uint8Array(32).fill(5)));
    const bent = {
      ...view(p.state),
      createdAt: far,
      pending: { createdAt: far },
      skipped: [
        {
          dh,
          keys: [
            [0, b64uEncode(new Uint8Array(32)), far],
            [1, b64uEncode(new Uint8Array(32)), ok],
          ],
        },
      ],
    };
    const r = view(
      p.e.encrypt({
        state: bent as never,
        plaintext: utf8("x"),
        ad: adOf(p, q),
      }).state,
    );
    expect(r["createdAt"]).toBe(nowIso);
    expect(r.pending!.createdAt).toBe(nowIso);
    // At the tolerance a stamp is kept as it is.
    expect(r.skipped[0]!.keys.map((k) => k[2])).toEqual([nowIso, ok]);
  });

  it("inspectSession returns the §9.4 fields and no key material", () => {
    const a = party("insp-a");
    const b = party("insp-b");
    found(a, b);
    expect(a.e.inspectSession(a.state!)).toEqual({
      suite: SUITE,
      role: "initiator",
      conversationId: "conv-1",
      selfDeviceId: "insp-a",
      peerDeviceId: "insp-b",
      pending: { createdAt: view(a.state).pending!.createdAt },
      pendingPrekeyDelete: null,
      createdAt: view(a.state)["createdAt"],
    });
    receive(b, a, send(a, b, "x"));
    expect(b.e.inspectSession(b.state!)).toMatchObject({
      role: "responder",
      pending: null,
      pendingPrekeyDelete: 1,
    });
    expectCode(
      () => a.e.inspectSession({ v: 3 } as never),
      "E2EE_INVALID_STATE",
    );
  });
});

describe("text", () => {
  it("decodes", () => expect(text(utf8("ok"))).toBe("ok"));
});
