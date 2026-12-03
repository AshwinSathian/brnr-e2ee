// Ported from 1.x test/security/rng.test.ts. A1: the brnr-e2ee/testing RNGs are refused without an
// explicit opt-in. A2: a stuck RNG is caught by the distinct-draw checks (SPEC-2.0 §15).
import { describe, expect, it } from "vitest";
import { createE2ee, type Rng } from "../src/index.js";
import { drbgRng, tapeRng } from "../src/testing.js";
import { CONV, expectCode } from "./helpers.js";

describe("A1: test RNGs need dangerouslyAllowTestRng", () => {
  it("drbgRng and tapeRng are refused by default and accepted only with the opt-in set to true", () => {
    const seed = new Uint8Array(32);
    expectCode(
      () => createE2ee({ rng: drbgRng(seed).rng }),
      "E2EE_RNG_UNAVAILABLE",
    );
    expectCode(() => createE2ee({ rng: tapeRng([]) }), "E2EE_RNG_UNAVAILABLE");
    expectCode(
      () =>
        createE2ee({
          rng: drbgRng(seed).rng,
          dangerouslyAllowTestRng: "true" as never,
        }),
      "E2EE_RNG_UNAVAILABLE",
    );
    const e = createE2ee({
      rng: drbgRng(seed).rng,
      dangerouslyAllowTestRng: true,
    });
    expect(e.generateIdentity("dev-1").boxSk).toHaveLength(43);
  });

  it("the brand is a registered symbol, so a test RNG from the other build is refused too", () => {
    const rng = Object.assign(
      (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
      { [Symbol.for("brnr-e2ee/test-rng")]: true },
    );
    expectCode(() => createE2ee({ rng }), "E2EE_RNG_UNAVAILABLE");
    // An RNG whose brand lookup throws is not a test RNG; its draws are checked as usual.
    const trapped = new Proxy(
      (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
      {
        get: () => {
          throw new Error("trap");
        },
      },
    );
    expect(() => createE2ee({ rng: trapped })).not.toThrow();
  });
});

describe("A2: an RNG that gets stuck after the health check is caught", () => {
  /** Real randomness until `stuck` is set, then the same bytes for every draw. */
  function stuckRng() {
    const r = { stuck: false };
    const rng: Rng = (n) =>
      r.stuck
        ? new Uint8Array(n).fill(0x41)
        : globalThis.crypto.getRandomValues(new Uint8Array(n));
    return { rng, e: createE2ee({ rng }), r };
  }

  it("generatePrekey fails", () => {
    const { e, r } = stuckRng();
    r.stuck = true;
    expectCode(
      () => e.generatePrekey({ conversationId: CONV, prekeyId: 1 }),
      "E2EE_RNG_UNAVAILABLE",
    );
  });

  it("initiateSession fails", () => {
    const { e, r } = stuckRng();
    const bob = e.generateIdentity("bob");
    const prekey = e.generatePrekey({ conversationId: CONV, prekeyId: 1 });
    const bundle = e.buildBundle({ device: bob, prekey });
    const invite = e.createInvite({ conversationId: CONV, bundle, prekey });
    const alice = e.generateIdentity("alice");
    r.stuck = true;
    expectCode(
      () =>
        e.initiateSession({
          conversationId: CONV,
          self: alice,
          peerBundle: bundle,
          ...invite,
        }),
      "E2EE_RNG_UNAVAILABLE",
    );
  });
});
