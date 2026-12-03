// createE2ee options, the default RNG, the RNG health check and the clock (SPEC-2.0 §13; 1.x §4.8).
// Replaces the option cases of the deleted 1.x test/edges.test.ts.
import { afterEach, describe, expect, it, vi } from "vitest";
import { createE2ee, type Rng } from "../src/index.js";
import { CONV, expectCode } from "./helpers.js";

const real = (n: number) =>
  globalThis.crypto.getRandomValues(new Uint8Array(n));
/** Draws from `first` for the two health-check draws, then real randomness. */
const health = (a: Uint8Array, b: Uint8Array): Rng => {
  const q = [a, b];
  return (n) => q.shift() ?? real(n);
};
const prekey = (now: () => unknown) =>
  createE2ee({ now: now as () => Date }).generatePrekey({
    conversationId: CONV,
    prekeyId: 1,
  });

afterEach(() => vi.unstubAllGlobals());

describe("options", () => {
  it("must be an object when present", () => {
    expectCode(() => createE2ee(5 as never), "E2EE_INVALID_INPUT");
    expectCode(() => createE2ee("x" as never), "E2EE_INVALID_INPUT");
    expect(() => createE2ee(null as never)).not.toThrow();
    expect(() => createE2ee({})).not.toThrow();
  });

  it("now must be a function; null means the default clock", () => {
    expectCode(() => createE2ee({ now: 5 as never }), "E2EE_INVALID_INPUT");
    expect(() =>
      createE2ee({ now: null as never }).generatePrekey({
        conversationId: CONV,
        prekeyId: 1,
      }),
    ).not.toThrow();
  });
});

describe("the default RNG", () => {
  it("is refused when globalThis.crypto is missing or has no getRandomValues", () => {
    vi.stubGlobal("crypto", undefined);
    expectCode(() => createE2ee(), "E2EE_RNG_UNAVAILABLE");
    vi.stubGlobal("crypto", {});
    expectCode(() => createE2ee(), "E2EE_RNG_UNAVAILABLE");
  });
});

describe("a caller's RNG", () => {
  it("must return a Uint8Array of the asked length", () => {
    for (const bad of [
      (n: number) => real(n + 1),
      (n: number) => real(n - 1),
      (n: number) => Array.from(real(n)),
      () => {
        throw new Error("down");
      },
    ])
      expectCode(() => createE2ee({ rng: bad as Rng }), "E2EE_RNG_UNAVAILABLE");
  });

  it("must pass the health check: neither draw all zero, and the two different", () => {
    const z = new Uint8Array(32);
    const x = real(32);
    const y = real(32);
    expectCode(() => createE2ee({ rng: health(z, y) }), "E2EE_RNG_UNAVAILABLE");
    expectCode(() => createE2ee({ rng: health(x, z) }), "E2EE_RNG_UNAVAILABLE");
    expectCode(
      () => createE2ee({ rng: health(x, x.slice()) }),
      "E2EE_RNG_UNAVAILABLE",
    );
    // One zero byte is not an all-zero draw.
    const oneZero = x.slice();
    oneZero[0] = 0;
    expect(() => createE2ee({ rng: health(oneZero, y) })).not.toThrow();
    expect(() => createE2ee({ rng: health(x, y) })).not.toThrow();
  });
});

describe("the clock", () => {
  it("must give a real, finite Date inside the timestamp range", () => {
    expectCode(() => prekey(() => new Date(NaN)), "E2EE_INVALID_INPUT");
    expectCode(() => prekey(() => 5), "E2EE_INVALID_INPUT");
    expectCode(
      () => prekey(() => Object.create(Date.prototype) as Date),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () => prekey(() => new Date(Date.UTC(10000, 0, 1))),
      "E2EE_INVALID_INPUT",
    );
    expectCode(
      () => prekey(() => new Date(Date.UTC(1999, 11, 31))),
      "E2EE_INVALID_INPUT",
    );
    expect(prekey(() => new Date(Date.UTC(2026, 0, 1))).createdAt).toBe(
      "2026-01-01T00:00:00.000Z",
    );
  });

  it("passes a caller's exception through", () => {
    expect(() =>
      prekey(() => {
        throw new Error("clock down");
      }),
    ).toThrow("clock down");
  });
});
