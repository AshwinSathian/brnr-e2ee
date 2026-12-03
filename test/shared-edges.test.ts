// Edges of the shared modules (codec, jcs, state parsing) that v3 still depends on. Ported from the
// deleted 1.x tests: security/keys X2, edges ("strict UTF-8", "jcs nesting", "final mutation gaps") and
// security/parsers (the RFC 8785 differential and the state-parser injection probe).
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  b64uDecode,
  b64uEncode,
  isCanonicalX25519,
  parseTimestamp,
  utf8DecodeStrict,
  utf8Encode,
} from "../src/codec.js";
import { canonicalJson } from "../src/jcs.js";
import { E2eeError } from "../src/index.js";
import { expectCode, hex, makeE2ee, pair, RUNS } from "./helpers.js";

const P = 2n ** 255n - 19n;
const le = (n: bigint) => {
  const o = new Uint8Array(32);
  for (let i = 0; i < 32; i++) o[i] = Number((n >> BigInt(8 * i)) & 255n);
  return o;
};

describe("X2: canonical X25519 public keys", () => {
  it("bit 255 and u ≥ p are rejected; u = p − 1 and below are accepted", () => {
    expect(isCanonicalX25519(le(P - 1n))).toBe(true);
    expect(isCanonicalX25519(le(9n))).toBe(true);
    for (const u of [P, P + 1n, P + 18n, 2n ** 255n, 2n ** 255n + 9n])
      expect(isCanonicalX25519(le(u))).toBe(false);
    // Not ≥ p: top byte 0x7f with a byte below 0xff in the middle, or a top byte of 0x7e.
    const mid = le(P);
    mid[15] = 0xfe;
    expect(isCanonicalX25519(mid)).toBe(true);
    const top7e = le(P);
    top7e[31] = 0x7e;
    expect(isCanonicalX25519(top7e)).toBe(true);
  });

  it("a bundle whose boxPk has bit 255 set is refused", () => {
    const { e } = makeE2ee("x2");
    const prekey = e.generatePrekey({ conversationId: "c", prekeyId: 1 });
    const bundle = e.buildBundle({
      device: e.generateIdentity("bob"),
      prekey,
    });
    const b = b64uDecode(bundle.boxPk)!;
    b[31] = b[31]! | 0x80;
    expectCode(
      () => e.parseBundle({ ...bundle, boxPk: b64uEncode(b) }),
      "E2EE_INVALID_INPUT",
    );
  });
});

describe("strict UTF-8", () => {
  it("valid boundaries decode like Node", () => {
    for (const h of [
      "7f",
      "c280",
      "dfbf",
      "e0a080",
      "efbfbf",
      "f0908080",
      "f0a08080",
      "f48fbfbf",
    ])
      expect(utf8DecodeStrict(hex(h)), h).toBe(
        Buffer.from(h, "hex").toString("utf8"),
      );
  });

  it("every invalid class is refused", () => {
    for (const h of [
      "80",
      "bf",
      "8080",
      "80bf",
      "bfbf",
      "c080",
      "c1bf",
      "c341",
      "c3",
      "e08080",
      "e0a0",
      "e0a041",
      "eda080",
      "edbfbf",
      "f08f8080",
      "f4908080",
      "f5808080",
      "f8888080",
      "f8a08080",
      "fc80808080",
      "ff",
      "f090804180",
    ])
      expect(utf8DecodeStrict(hex(h)), h).toBeNull();
  });

  it("a high surrogate followed by U+E000 is lone", () => {
    expect(utf8Encode(String.fromCharCode(0xd800, 0xe000))).toBeNull();
  });
});

describe("base64url and timestamps take real strings only", () => {
  it("rejects bad characters, impossible lengths and string-like objects", () => {
    for (const s of ["Zm9v!A", "Zm9vY", "Zm9vYm*y"])
      expect(b64uDecode(s), s).toBeNull();
    const fake = { toString: () => "2026-10-22T12:00:00.000Z" };
    expect(parseTimestamp(fake)).toBeNull();
    expect(parseTimestamp(1)).toBeNull();
    expect(parseTimestamp("+010000-01-01T00:00:00.000Z")).toBeNull();
    expect(parseTimestamp("9999-12-31T23:59:59.999Z")).not.toBeNull();
  });
});

describe("JCS nesting", () => {
  it("is capped at 32 levels", () => {
    let ok: unknown = "x";
    for (let i = 0; i < 32; i++) ok = { a: ok };
    expect(canonicalJson(ok)).toContain("x");
    expectCode(() => canonicalJson({ a: ok }), "E2EE_INVALID_INPUT");
    let arr: unknown = 1;
    for (let i = 0; i < 32; i++) arr = [arr];
    expect(canonicalJson(arr)).toContain("1");
    expectCode(() => canonicalJson([arr]), "E2EE_INVALID_INPUT");
  });
});

// ---- canonicalJson against an independent RFC 8785 serialiser ----

const ESC: Record<number, string> = {
  8: "\\b",
  9: "\\t",
  10: "\\n",
  12: "\\f",
  13: "\\r",
  34: '\\"',
  92: "\\\\",
};

/** RFC 8785 §3.2.2.2 string escaping, written by hand rather than with JSON.stringify. */
function esc(s: string): string {
  let o = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdfff) {
      const d = s.charCodeAt(i + 1);
      if (c > 0xdbff || !(d >= 0xdc00 && d <= 0xdfff)) throw new Error("lone");
      o += s[i]! + s[i + 1]!;
      i++;
    } else if (ESC[c]) o += ESC[c];
    else if (c < 0x20) o += "\\u" + c.toString(16).padStart(4, "0");
    else o += s[i];
  }
  return o + '"';
}

const cmp = (a: string, b: string): number => {
  for (let i = 0; i < Math.min(a.length, b.length); i++)
    if (a.charCodeAt(i) !== b.charCodeAt(i))
      return a.charCodeAt(i) - b.charCodeAt(i);
  return a.length - b.length;
};

function rfc8785(v: unknown): string {
  if (typeof v === "string") return esc(v);
  if (typeof v === "number") {
    if (
      !Number.isSafeInteger(v) ||
      v < 0 ||
      v > 2 ** 31 - 1 ||
      Object.is(v, -0)
    )
      throw new Error("num");
    return String(v);
  }
  if (Array.isArray(v)) return `[${v.map(rfc8785).join(",")}]`;
  if (
    v &&
    typeof v === "object" &&
    [Object.prototype, null].includes(Object.getPrototypeOf(v) as object)
  ) {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o)
      .sort(cmp)
      .map((k) => esc(k) + ":" + rfc8785(o[k]))
      .join(",")}}`;
  }
  throw new Error("type");
}

const str = fc.string({
  unit: fc.oneof(
    fc.constantFrom(
      "\ud800",
      "\udfff",
      " ",
      "\x7f",
      "\x00",
      "\x1f",
      '"',
      "\\",
      "\u{1F600}",
      "￿",
      "é",
      "é",
    ),
    fc.integer({ min: 0, max: 0xffff }).map((c) => String.fromCharCode(c)),
  ),
  maxLength: 6,
});
const val = fc.letrec((tie) => ({
  v: fc.oneof(
    { depthSize: "small", withCrossShrink: true },
    str,
    fc.oneof(
      fc.integer({ min: -2, max: 2 ** 31 + 2 }),
      fc.constantFrom(-0, 1e21, 5e-324, 2 ** 53, 0.5),
    ),
    fc.array(tie("v"), { maxLength: 4 }),
    fc.dictionary(str, tie("v"), { maxKeys: 4 }),
  ),
})).v;

describe("canonicalJson differential", () => {
  it("agrees with an independent RFC 8785 serialiser on accept/reject and bytes", () => {
    fc.assert(
      fc.property(val, (v) => {
        let a: string | Error;
        let b: string | Error;
        try {
          a = canonicalJson(v);
        } catch (e) {
          expect(e).toBeInstanceOf(E2eeError);
          a = e as Error;
        }
        try {
          b = rfc8785(v);
        } catch (e) {
          b = e as Error;
        }
        expect(typeof a).toBe(typeof b);
        if (typeof a === "string") expect(a).toBe(b);
      }),
      { numRuns: RUNS * 10 },
    );
  });
});

describe("state parser injection", () => {
  it("rejects __proto__ and extra keys without polluting prototypes", () => {
    const { a } = pair("inject");
    const ser = a.e.serializeState(a.state!);
    const o = JSON.parse(ser) as Record<string, unknown>;
    const bad = [
      ser.replace(/^\{/, '{"__proto__":{"polluted":1},'),
      JSON.stringify({ ...o, extra: 1 }),
    ];
    for (const b of bad)
      expectCode(() => a.e.parseState(b), "E2EE_INVALID_STATE");
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
    expect(a.e.serializeState(a.e.parseState(ser))).toBe(ser);
  });
});
