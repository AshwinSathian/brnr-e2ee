// Property tests for the v3 bundle parser (ported from 1.x test/security/parsers.test.ts): any input either
// parses to a bundle that round-trips, or throws E2eeError with one of the codes SPEC-2.0 §14 allows.
import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { E2eeError } from "../../src/errors.js";
import { makeE2ee, RUNS } from "./helpers.js";

const { e } = makeE2ee("parsers");
const good = e.buildBundle({
  device: e.generateIdentity("bob"),
  prekey: e.generatePrekey(1),
});
const ALLOWED = new Set([
  "E2EE_INVALID_INPUT",
  "E2EE_UNSUPPORTED_VERSION",
  "E2EE_UNSUPPORTED_SUITE",
  "E2EE_INVALID_KEY",
]);

const outcome = (x: unknown): string => {
  try {
    const b = e.parseBundle(x);
    expect(e.parseBundle(JSON.stringify(b))).toEqual(b);
    return "ok";
  } catch (err) {
    if (!(err instanceof E2eeError)) throw err;
    return err.code;
  }
};

describe("parseBundle properties", () => {
  it("arbitrary values only ever yield an allowed code", () => {
    fc.assert(
      fc.property(fc.anything(), (x) => {
        const r = outcome(x);
        return r !== "ok" && ALLOWED.has(r);
      }),
      { numRuns: RUNS },
    );
  });

  it("one field replaced by an arbitrary value: an allowed code, or a bundle that round-trips", () => {
    const keys = Object.keys(good);
    fc.assert(
      fc.property(fc.constantFrom(...keys), fc.anything(), (k, v) => {
        const r = outcome({ ...good, [k]: v });
        return r === "ok" || ALLOWED.has(r);
      }),
      { numRuns: RUNS },
    );
  });

  it("arbitrary JSON text never escapes as a non-E2eeError", () => {
    fc.assert(
      fc.property(fc.string(), (s) => ALLOWED.has(outcome(s))),
      { numRuns: RUNS },
    );
  });
});
