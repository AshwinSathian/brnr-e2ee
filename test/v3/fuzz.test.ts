// Fuzz (ported from 1.x test/fuzz): parse, decrypt and acceptSession with random and mutated inputs.
// Every outcome is a valid result or a typed E2eeError, and no input state is ever changed.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { E2EE_ERROR_CODES, E2eeError } from "../../src/errors.js";
import type { MessageV3, SessionState } from "../../src/v3/types.js";
import { adOf, CONV, found, party, receive, RUNS, send } from "./helpers.js";

function typedOrOk(f: () => unknown): unknown {
  try {
    return f();
  } catch (e) {
    expect(e).toBeInstanceOf(E2eeError);
    expect(E2EE_ERROR_CODES).toContain((e as E2eeError).code);
    return undefined;
  }
}

const a = party("fuzz-a");
const b = party("fuzz-b");
found(a, b);
const founding = send(a, b, "founding");
const cand = b.e.acceptSession({
  conversationId: CONV,
  self: b.device,
  message: founding,
  lookupPrekey: (id) => b.prekeys.get(id),
});
receive(b, a, founding);
receive(a, b, send(b, a, "reply"));
const live = send(a, b, "live");
const stateText = b.e.serializeState(b.state!);
const candText = JSON.stringify(cand);
const bundle = b.e.buildBundle({ device: b.device, prekey: b.prekeys.get(1)! });

/** Replaces (or deletes) the value at a random path of a JSON value. */
function mutate(base: unknown, pathPick: number[], replacement: unknown) {
  const root = structuredClone(base) as Record<string, unknown>;
  let node: unknown = root;
  for (let depth = 0; depth < pathPick.length; depth++) {
    if (typeof node !== "object" || node === null) break;
    const keys = Object.keys(node);
    if (keys.length === 0) break;
    const k = keys[pathPick[depth]! % keys.length]!;
    const child = (node as Record<string, unknown>)[k];
    if (
      depth === pathPick.length - 1 ||
      typeof child !== "object" ||
      child === null
    ) {
      if (replacement === "__delete__") Reflect.deleteProperty(node, k);
      else (node as Record<string, unknown>)[k] = replacement;
      break;
    }
    node = child;
  }
  return root;
}

const replacement = fc.oneof(
  fc.constant("__delete__"),
  fc.jsonValue(),
  fc.integer(),
  fc.constantFrom(
    -0,
    2 ** 31 - 1,
    2 ** 31,
    1.5,
    -1,
    "",
    "AAAA",
    "A".repeat(43),
    "A".repeat(16),
    null,
    true,
  ),
  fc.string(),
);
const mutated = (base: unknown) =>
  fc
    .tuple(fc.array(fc.nat(), { minLength: 1, maxLength: 4 }), replacement)
    .map(([p, r]) => mutate(base, p, r));

describe("parse fuzz", () => {
  it("random values and JSON text", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.anything(),
          fc.jsonValue().map((v) => JSON.stringify(v)),
          fc.string(),
        ),
        (x) => {
          typedOrOk(() => a.e.parseBundle(x));
          typedOrOk(() => a.e.parseState(x as string));
          typedOrOk(() => a.e.canonicalJson(x));
        },
      ),
      { numRuns: RUNS },
    );
  });

  it("mutated state and bundle: typed error, or a parse that re-serializes canonically", () => {
    fc.assert(
      fc.property(mutated(JSON.parse(stateText)), mutated(bundle), (st, bu) => {
        const ps = typedOrOk(() => b.e.parseState(JSON.stringify(st)));
        if (ps)
          expect(
            b.e.parseState(b.e.serializeState(ps as SessionState)),
          ).toEqual(ps);
        const pb = typedOrOk(() => b.e.parseBundle(bu));
        if (pb) expect(b.e.parseBundle(JSON.stringify(pb))).toEqual(pb);
      }),
      { numRuns: RUNS },
    );
  });
});

describe("decrypt and acceptSession fuzz", () => {
  it("mutated messages: a valid decrypt or a typed error; input states unchanged", () => {
    fc.assert(
      fc.property(
        fc.oneof(mutated(live), mutated(founding)),
        fc.boolean(),
        (m, useCand) => {
          typedOrOk(() =>
            b.e.decrypt({
              state: useCand ? cand : b.state!,
              message: m as unknown as MessageV3,
              expectedAd: adOf(a, b),
            }),
          );
          typedOrOk(() =>
            b.e.acceptSession({
              conversationId: CONV,
              self: b.device,
              message: m as unknown as MessageV3,
              lookupPrekey: (id) => b.prekeys.get(id),
            }),
          );
          expect(b.e.serializeState(b.state!)).toBe(stateText);
          expect(JSON.stringify(cand)).toBe(candText);
        },
      ),
      { numRuns: RUNS },
    );
  });

  it("byte flips in the ciphertext, nonce, kemCt or pskTag never decrypt", () => {
    fc.assert(
      fc.property(
        fc.constantFrom("ciphertext", "nonce", "kemCt", "pskTag"),
        fc.boolean(),
        fc.nat(),
        fc.integer({ min: 1, max: 255 }),
        (field, onFounding, pos, x) => {
          const base = onFounding || field === "kemCt" || field === "pskTag";
          const msg = structuredClone(base ? founding : live);
          const holder = (field === "kemCt" || field === "pskTag"
            ? msg.handshake
            : msg) as unknown as Record<string, string>;
          const raw = Buffer.from(holder[field]!, "base64url");
          raw[pos % raw.length]! ^= x;
          holder[field] = raw.toString("base64url");
          const st = base ? cand : b.state!;
          expect(
            typedOrOk(() =>
              b.e.decrypt({ state: st, message: msg, expectedAd: adOf(a, b) }),
            ),
          ).toBeUndefined();
        },
      ),
      { numRuns: RUNS },
    );
  });
});
